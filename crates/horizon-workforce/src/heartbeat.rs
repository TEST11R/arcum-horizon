//! Signed worker liveness for Central. The operator supplies enrollment
//! metadata independently of the report. No worker is launched here.
use super::*;
use horizon_core::catalogue::Zone;
use horizon_store::worker_approval::{
    worker::{ExpectedWorker, Report},
    Registry,
};
use mh_workload::WorkerId;

#[derive(Clone, Copy)]
pub struct Enrollment<'a> {
    pub zone: &'a Zone,
    pub worker: &'a WorkerId,
    pub principal: &'a Name,
    pub public_key: &'a [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Pulse {
    pub sequence: i64,
    pub signed_at: u64,
    pub load: u8,
}

/// Stable native identity. Changes require a separately approved enrollment.
/// The supplied Zone must be current and independently resolved by Central.
pub fn identity(enrollment: &Enrollment<'_>, worker: &Worker<'_>) -> Result<[u8; 32], Error> {
    let def = worker.definition;
    if enrollment.worker.as_str() != worker.id.as_str()
        || &enrollment.zone.key != worker.zone
        || *enrollment.public_key == [0; 32]
        || def.artifact_digest == [0; 32]
        || def.key.family != Family::Arcum
        || worker.declared.is_empty()
        || !worker.declared.is_subset(&def.capabilities)
        || worker.declared.len() > u16::MAX as usize
        || worker.workloads.is_empty()
        || worker.workloads.iter().any(|w| !w.compatible(def.rank))
    {
        return Err(Error::WorkerIdentity);
    }
    let mut bytes = b"HZWRKR01".to_vec();
    for name in [
        &worker.zone.tenant,
        &worker.zone.zone,
        &enrollment.zone.zero_id,
        &enrollment.zone.mini_id,
        worker.id,
        enrollment.principal,
        &def.key.kind,
        &def.key.version,
    ] {
        field(&mut bytes, name.as_str());
    }
    field(&mut bytes, def.rank.label());
    bytes.extend_from_slice(enrollment.public_key);
    bytes.extend_from_slice(&def.artifact_digest);
    bytes.extend_from_slice(&(worker.declared.len() as u16).to_be_bytes());
    for name in worker.declared {
        field(&mut bytes, name.as_str());
    }
    bytes.push(worker.workloads.len() as u8);
    for workload in worker.workloads {
        field(&mut bytes, workload.legacy_label());
    }
    Ok(digest(&SHA256, &bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length"))
}

/// Fixed domain separates this proof from owner, package and session signatures.
/// The strictly increasing native per-worker sequence is the one-use nonce.
pub fn signing_payload(identity: [u8; 32], pulse: Pulse) -> Result<[u8; 57], Error> {
    if identity == [0; 32] || pulse.sequence < 1 || pulse.signed_at == 0 || pulse.load > 100 {
        return Err(Error::InvalidRecord);
    }
    let mut bytes = [0; 57];
    bytes[..8].copy_from_slice(b"HZWHBT01");
    bytes[8..40].copy_from_slice(&identity);
    bytes[40..48].copy_from_slice(&pulse.sequence.to_be_bytes());
    bytes[48..56].copy_from_slice(&pulse.signed_at.to_be_bytes());
    bytes[56] = pulse.load;
    Ok(bytes)
}

fn fresh(now: Duration, pulse: Pulse) -> bool {
    now.checked_sub(Duration::from_secs(pulse.signed_at))
        .is_some_and(|age| age <= Duration::from_secs(90))
}

pub(crate) fn verify(
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
    principal: &Name,
    pulse: Pulse,
    signature: &[u8],
    now: Duration,
) -> Result<([u8; 32], Report), Error> {
    if principal != enrollment.principal || !fresh(now, pulse) {
        return Err(Error::WorkerIdentity);
    }
    let id = identity(enrollment, worker)?;
    let payload = signing_payload(id, pulse)?;
    UnparsedPublicKey::new(&ED25519, enrollment.public_key)
        .verify(&payload, signature)
        .map_err(|_| Error::WorkerIdentity)?;
    Ok((
        id,
        Report {
            sequence: pulse.sequence,
            signed_at: pulse.signed_at,
            load: pulse.load,
            digest: digest(&SHA256, &payload)
                .as_ref()
                .try_into()
                .expect("SHA-256 length"),
        },
    ))
}

/// Use three fresh request IDs for locate, read and versioned update.
/// After uncertainty inspect the stored report using new read IDs only.
pub fn record(
    registry: &Registry,
    ids: [[u8; 16]; 3],
    credentials: Credentials<'_>,
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
    signed: (Pulse, &[u8]),
    placement: &placement::PlacementChecks<'_>,
) -> Result<u64, Error> {
    placement.validate(&ids)?;
    let (pulse, signature) = signed;
    let before = wall()?;
    let (id, report) = verify(
        enrollment,
        worker,
        credentials.principal,
        pulse,
        signature,
        before,
    )?;
    let decision = credentials
        .client
        .workforce_authorize(
            credentials.token,
            credentials.principal,
            &worker.zone.tenant,
            (horizon_auth::WorkforceAction::Heartbeat, id),
            credentials.proofs,
        )
        .map_err(|_| Error::Authorization)?;
    let guard = LiveGuard::new(before);
    let allowed = || guard.check(wall(), |now| decision.is_unexpired() && fresh(now, pulse));
    let before_placement = placement.before(enrollment.zone, &allowed)?;
    let entry = registry
        .worker_while([ids[0], ids[1]], worker.zone, worker.id, &allowed)
        .map_err(|_| Error::Storage)?
        .ok_or(Error::WorkerIdentity)?;
    match registry.record_heartbeat(ids[2], entry, id, report, &allowed) {
        Ok(version) if allowed() => {
            let unchanged = placement.unchanged(enrollment.zone, &before_placement, &allowed);
            placement::finish(version, unchanged && allowed(), true)
        }
        Ok(_) | Err(horizon_store::Error::MutationUnknown) => Err(Error::MutationUnknown),
        Err(_) => Err(Error::Storage),
    }
}

fn mutation_result(result: Result<u64, horizon_store::Error>, valid: bool) -> Result<u64, Error> {
    match result {
        Err(horizon_store::Error::MutationUnknown) => Err(Error::MutationUnknown),
        Err(_) => Err(Error::Storage),
        Ok(_) if !valid => Err(Error::MutationUnknown),
        Ok(version) => Ok(version),
    }
}

/// Trusted operator reservation and independent placement observations.
pub struct EnrollmentAttempt<'a> {
    pub id: [u8; 16],
    pub row: std::num::NonZeroU64,
    pub placement: &'a placement::PlacementChecks<'a>,
}

impl EnrollmentAttempt<'_> {
    /// Capture before submission; persistence and provenance remain the
    /// caller's responsibility.
    pub fn original_ids(&self) -> OriginalPlacedAttempt<1> {
        OriginalPlacedAttempt {
            operation: [self.id],
            placement: self.placement.ids,
        }
    }
}

/// Enroll one exact worker identity under an independent Auth decision.
/// The row is operator-reserved, enrollment is an insert, and an uncertain
/// result must be reconciled through a fresh read rather than replayed. Package
/// approval and execution authority are separate checks.
pub fn enroll(
    registry: &Registry,
    attempt: EnrollmentAttempt<'_>,
    credentials: Credentials<'_>,
    authority: &Authority<'_>,
    worker: &Worker<'_>,
) -> Result<u64, Error> {
    let EnrollmentAttempt { id, row, placement } = attempt;
    placement.validate(&[id])?;
    if authority.owner_key == authority.enrollment.public_key {
        return Err(Error::WorkerIdentity);
    }
    let identity = identity(&authority.enrollment, worker)?;
    let decision = credentials
        .client
        .workforce_authorize(
            credentials.token,
            credentials.principal,
            &worker.zone.tenant,
            (horizon_auth::WorkforceAction::WorkerEnroll, identity),
            credentials.proofs,
        )
        .map_err(|_| Error::Authorization)?;
    let guard = LiveGuard::new(wall()?);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let before = placement.before(authority.enrollment.zone, &allowed)?;
    let result = registry.enroll_worker(id, row, worker.zone, worker.id, identity, &allowed);
    let version = mutation_result(result, allowed())?;
    let unchanged = placement.unchanged(authority.enrollment.zone, &before, &allowed);
    placement::finish(version, unchanged && allowed(), true)
}

/// A readback is historical enrollment evidence only, including a tombstone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentReadback {
    Unresolved,
    Enrolled,
    EnrolledAndRetired,
}

fn classify_enrollment(
    identity: [u8; 32],
    row: Option<([u8; 32], bool)>,
) -> Result<EnrollmentReadback, Error> {
    match row {
        None => Ok(EnrollmentReadback::Unresolved),
        Some((actual, _)) if actual != identity => Err(Error::WorkerIdentity),
        Some((_, true)) => Ok(EnrollmentReadback::EnrolledAndRetired),
        Some((_, false)) => Ok(EnrollmentReadback::Enrolled),
    }
}

// The caller must preserve the actual IDs used by the uncertain operation.
// This check prevents accidental reuse; it cannot authenticate that history.
pub struct OriginalPlacedAttempt<const N: usize> {
    pub operation: [[u8; 16]; N],
    pub placement: [[u8; 16]; 4],
}

impl OriginalPlacedAttempt<3> {
    /// Capture the IDs passed to one heartbeat record call before submission.
    pub fn heartbeat(operation: [[u8; 16]; 3], placement: &placement::PlacementChecks<'_>) -> Self {
        Self {
            operation,
            placement: placement.ids,
        }
    }
}

fn fresh_read_ids(
    read: &[[u8; 16]; 2],
    operation: &[[u8; 16]],
    placement: &[[u8; 16]],
) -> Result<(), Error> {
    let all: std::collections::BTreeSet<_> =
        read.iter().chain(operation).chain(placement).collect();
    if all.contains(&[0; 16]) || all.len() != read.len() + operation.len() + placement.len() {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

/// Independently authorize a fresh worker read to reconcile an uncertain
/// enrollment. No write is submitted and no execution permission is issued.
pub fn reconcile_enrollment(
    registry: &Registry,
    ids: [[u8; 16]; 2],
    original: OriginalPlacedAttempt<1>,
    credentials: Credentials<'_>,
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
) -> Result<EnrollmentReadback, Error> {
    fresh_read_ids(&ids, &original.operation, &original.placement)?;
    let identity = identity(enrollment, worker)?;
    let decision = credentials
        .client
        .workforce_authorize(
            credentials.token,
            credentials.principal,
            &worker.zone.tenant,
            (horizon_auth::WorkforceAction::WorkerRead, identity),
            credentials.proofs,
        )
        .map_err(|_| Error::Authorization)?;
    let guard = LiveGuard::new(wall()?);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let entry = registry
        .worker_while(ids, worker.zone, worker.id, &allowed)
        .map_err(|_| Error::Storage)?;
    if !allowed() {
        return Err(Error::Authorization);
    }
    classify_enrollment(
        identity,
        entry
            .as_ref()
            .map(|entry| (entry.identity(), entry.retired())),
    )
}

fn retirement_matches(expected: [u8; 32], actual: [u8; 32], retired: bool) -> bool {
    expected == actual && !retired
}

/// Permanently retire the exact enrolled identity under a separate Auth
/// decision. This remains possible after zone retirement and does not revoke
/// existing leases or grant execution authority. Never retry an uncertain write.
pub fn retire(
    registry: &Registry,
    ids: [[u8; 16]; 3],
    credentials: Credentials<'_>,
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
) -> Result<u64, Error> {
    if ids.contains(&[0; 16])
        || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
    {
        return Err(Error::InvalidRecord);
    }
    let identity = identity(enrollment, worker)?;
    let decision = credentials
        .client
        .workforce_authorize(
            credentials.token,
            credentials.principal,
            &worker.zone.tenant,
            (horizon_auth::WorkforceAction::WorkerRetire, identity),
            credentials.proofs,
        )
        .map_err(|_| Error::Authorization)?;
    let guard = LiveGuard::new(wall()?);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let entry = registry
        .worker_while([ids[0], ids[1]], worker.zone, worker.id, &allowed)
        .map_err(|_| Error::Storage)?
        .ok_or(Error::WorkerIdentity)?;
    if !allowed() {
        return Err(Error::Authorization);
    }
    if !retirement_matches(identity, entry.identity(), entry.retired()) {
        return Err(Error::WorkerIdentity);
    }
    let result = registry.retire_worker(ids[2], entry, &allowed);
    mutation_result(result, allowed())
}

/// A missing or active row cannot prove an uncertain retirement failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirementReadback {
    Unresolved,
    Retired,
}

fn classify_retirement(
    identity: [u8; 32],
    row: Option<([u8; 32], bool)>,
) -> Result<RetirementReadback, Error> {
    match row {
        None => Ok(RetirementReadback::Unresolved),
        Some((actual, _)) if actual != identity => Err(Error::WorkerIdentity),
        Some((_, true)) => Ok(RetirementReadback::Retired),
        Some((_, false)) => Ok(RetirementReadback::Unresolved),
    }
}

/// Separately authorized readback after an uncertain retirement. No heartbeat
/// is required, no write is issued, and unresolved does not authorize retry.
pub fn reconcile_retirement(
    registry: &Registry,
    ids: [[u8; 16]; 2],
    original_ids: [[u8; 16]; 3],
    credentials: Credentials<'_>,
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
) -> Result<RetirementReadback, Error> {
    fresh_read_ids(&ids, &original_ids, &[])?;
    let identity = identity(enrollment, worker)?;
    let decision = credentials
        .client
        .workforce_authorize(
            credentials.token,
            credentials.principal,
            &worker.zone.tenant,
            (horizon_auth::WorkforceAction::WorkerRead, identity),
            credentials.proofs,
        )
        .map_err(|_| Error::Authorization)?;
    let guard = LiveGuard::new(wall()?);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let entry = registry
        .worker_while(ids, worker.zone, worker.id, &allowed)
        .map_err(|_| Error::Storage)?;
    if !allowed() {
        return Err(Error::Authorization);
    }
    classify_retirement(
        identity,
        entry
            .as_ref()
            .map(|entry| (entry.identity(), entry.retired())),
    )
}

/// The latest native report can establish only an exact observed heartbeat.
/// A later report has overwritten the old one and leaves its outcome unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatReadback {
    Unresolved,
    Recorded,
    RecordedAndRetired,
}

fn classify(
    identity: [u8; 32],
    expected: Report,
    entry: Option<([u8; 32], Option<Report>, bool)>,
) -> Result<HeartbeatReadback, Error> {
    let Some(entry) = entry else {
        return Ok(HeartbeatReadback::Unresolved);
    };
    if entry.0 != identity {
        return Err(Error::WorkerIdentity);
    }
    if entry.1 != Some(expected) {
        return Ok(HeartbeatReadback::Unresolved);
    }
    Ok(if entry.2 {
        HeartbeatReadback::RecordedAndRetired
    } else {
        HeartbeatReadback::Recorded
    })
}

/// Compute the exact resource digest needed for a separately scoped Auth
/// decision. This does not validate a signature or confer authority.
pub fn readback_resource(
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
    pulse: Pulse,
) -> Result<[u8; 32], Error> {
    let payload = signing_payload(identity(enrollment, worker)?, pulse)?;
    Ok(digest(&SHA256, &payload)
        .as_ref()
        .try_into()
        .expect("SHA-256 length"))
}

/// Independently authorize a read of the latest report for this exact pulse.
/// The Auth resource includes the digest of the identity-bound signing payload.
/// This does not require current placement or issue a write, execution grant,
/// or retry. Preserve the original pulse after any uncertain submission.
pub fn reconcile(
    registry: &Registry,
    ids: [[u8; 16]; 2],
    original: OriginalPlacedAttempt<3>,
    credentials: Credentials<'_>,
    enrollment: &Enrollment<'_>,
    worker: &Worker<'_>,
    pulse: Pulse,
) -> Result<HeartbeatReadback, Error> {
    fresh_read_ids(&ids, &original.operation, &original.placement)?;
    let identity = identity(enrollment, worker)?;
    let resource = readback_resource(enrollment, worker, pulse)?;
    let expected = Report {
        sequence: pulse.sequence,
        signed_at: pulse.signed_at,
        load: pulse.load,
        digest: resource,
    };
    let decision = credentials
        .client
        .workforce_authorize(
            credentials.token,
            credentials.principal,
            &worker.zone.tenant,
            (
                horizon_auth::WorkforceAction::HeartbeatRead,
                expected.digest,
            ),
            credentials.proofs,
        )
        .map_err(|_| Error::Authorization)?;
    let guard = LiveGuard::new(wall()?);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let entry = registry
        .worker_while(ids, worker.zone, worker.id, &allowed)
        .map_err(|_| Error::Storage)?;
    let observed = entry
        .as_ref()
        .map(|entry| (entry.identity(), entry.latest(), entry.retired()));
    if !allowed() {
        return Err(Error::Authorization);
    }
    classify(identity, expected, observed)
}

pub(crate) fn expected(
    authority: &Authority<'_>,
    worker: &Worker<'_>,
) -> Result<ExpectedWorker, Error> {
    if authority.owner_key == authority.enrollment.public_key {
        return Err(Error::WorkerIdentity);
    }
    Ok(ExpectedWorker {
        identity: identity(&authority.enrollment, worker)?,
        signed_at: worker.heartbeat.ok_or(Error::WorkerIdentity)?,
    })
}

#[cfg(test)]
mod readback_tests {
    use super::*;

    #[test]
    fn readback_ids_cannot_alias_the_original_worker_attempt() {
        let operation = [[1; 16], [2; 16], [3; 16]];
        let placement = [[4; 16], [5; 16], [6; 16], [7; 16]];
        let read = [[8; 16], [9; 16]];
        assert_eq!(fresh_read_ids(&read, &operation, &placement), Ok(()));
        assert_eq!(fresh_read_ids(&read, &operation[..1], &placement), Ok(()));
        assert_eq!(fresh_read_ids(&read, &operation, &[]), Ok(()));
        for id in operation.iter().chain(&placement) {
            assert_eq!(
                fresh_read_ids(&[[8; 16], *id], &operation, &placement),
                Err(Error::InvalidRecord)
            );
        }
        assert_eq!(
            fresh_read_ids(&[[8; 16]; 2], &operation, &[]),
            Err(Error::InvalidRecord)
        );
        assert_eq!(
            fresh_read_ids(&[[0; 16], [8; 16]], &operation, &[]),
            Err(Error::InvalidRecord)
        );
        assert_eq!(
            fresh_read_ids(&read, &[[1; 16]; 3], &[]),
            Err(Error::InvalidRecord)
        );
    }
    #[test]
    fn enrollment_and_retirement_unknown_outcomes_stay_unknown() {
        assert_eq!(
            mutation_result(Err(horizon_store::Error::MutationUnknown), true),
            Err(Error::MutationUnknown)
        );
        assert_eq!(
            mutation_result(Err(horizon_store::Error::MutationUnknown), false),
            Err(Error::MutationUnknown)
        );
        assert_eq!(mutation_result(Ok(7), false), Err(Error::MutationUnknown));
        assert_eq!(
            mutation_result(Err(horizon_store::Error::Rejected), true),
            Err(Error::Storage)
        );
        assert_eq!(mutation_result(Ok(7), true), Ok(7));
    }
    #[test]
    fn enrollment_readback_requires_matching_identity() {
        let id = [1; 32];
        assert_eq!(
            classify_enrollment(id, None),
            Ok(EnrollmentReadback::Unresolved)
        );
        assert_eq!(
            classify_enrollment(id, Some((id, false))),
            Ok(EnrollmentReadback::Enrolled)
        );
        assert_eq!(
            classify_enrollment(id, Some((id, true))),
            Ok(EnrollmentReadback::EnrolledAndRetired)
        );
        assert_eq!(
            classify_enrollment(id, Some(([2; 32], false))),
            Err(Error::WorkerIdentity)
        );
    }
    #[test]
    fn retirement_readback_only_confirms_matching_tombstone() {
        let identity = [1; 32];
        assert_eq!(
            classify_retirement(identity, None),
            Ok(RetirementReadback::Unresolved)
        );
        assert_eq!(
            classify_retirement(identity, Some((identity, false))),
            Ok(RetirementReadback::Unresolved)
        );
        assert_eq!(
            classify_retirement(identity, Some((identity, true))),
            Ok(RetirementReadback::Retired)
        );
        assert_eq!(
            classify_retirement(identity, Some(([2; 32], true))),
            Err(Error::WorkerIdentity)
        );
    }
    #[test]
    fn retirement_rejects_foreign_or_already_retired_worker() {
        assert!(retirement_matches([1; 32], [1; 32], false));
        assert!(!retirement_matches([1; 32], [2; 32], false));
        assert!(!retirement_matches([1; 32], [1; 32], true));
    }
    #[test]
    fn readback_requires_exact_identity_and_full_report() {
        let id = [1; 32];
        let report = Report {
            sequence: 3,
            signed_at: 100,
            load: 10,
            digest: [2; 32],
        };
        assert_eq!(
            classify(id, report, None),
            Ok(HeartbeatReadback::Unresolved)
        );
        assert_eq!(
            classify(id, report, Some((id, None, false))),
            Ok(HeartbeatReadback::Unresolved)
        );
        assert_eq!(
            classify(id, report, Some((id, Some(report), false))),
            Ok(HeartbeatReadback::Recorded)
        );
        assert_eq!(
            classify(id, report, Some((id, Some(report), true))),
            Ok(HeartbeatReadback::RecordedAndRetired)
        );
        assert_eq!(
            classify(id, report, Some(([3; 32], Some(report), false))),
            Err(Error::WorkerIdentity)
        );
        for changed in [
            Report {
                sequence: 4,
                ..report
            },
            Report {
                signed_at: 101,
                ..report
            },
            Report { load: 11, ..report },
            Report {
                digest: [4; 32],
                ..report
            },
        ] {
            assert_eq!(
                classify(id, report, Some((id, Some(changed), false))),
                Ok(HeartbeatReadback::Unresolved)
            );
        }
    }
}
