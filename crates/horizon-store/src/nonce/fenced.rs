//! Same-table policy-stamp fence and regional nonce receipt.
//! Storage primitive only: a trusted policy producer must own all writes.
//! Do not use receipts to disclose a preflight result or enable execution.
use super::{material, PreparedAdvisory, Receipt, ReceiptState, RecordedDecision};
use crate::{
    ensure_origin, guarded_lookup, mutation, open_private_table, read_error, read_ids, request_id,
    submit_while, Error,
};
use horizon_core::catalogue::{Name, ZoneKey};
use libssdb::client::{decode_scalars, Change, Operation, Outcome, Scalar, ScalarRef, Session};
use sha2::{Digest, Sha256};
use std::{num::NonZeroU64, path::Path, sync::Arc};

pub const TABLE: &str = "horizon-preflight";
pub const SCHEMA: [&str; 5] = ["!text", "integer", "bytes", "boolean", "bytes"];
const COLUMNS: [u8; 5] = [0, 1, 2, 3, 4];

/// Reference to a producer's complete authoritative snapshot, not a digest of
/// caller input. No equality on this structure can establish authority by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyStamp {
    pub revision: NonZeroU64,
    pub fingerprint: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PolicyValue {
    stamp: PolicyStamp,
    active: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Snapshot {
    origin: Arc<()>,
    zone: ZoneKey,
    row: NonZeroU64,
    row_version: NonZeroU64,
    policy: PolicyValue,
}

impl Snapshot {
    /// A blocked snapshot provides no eligible fingerprint.
    pub fn active_stamp(&self) -> Option<PolicyStamp> {
        self.policy.active.then_some(self.policy.stamp)
    }
}

/// One enrollment is authoritative for this scope. Legacy nonce-only writes
/// in the other table must not be used as an alternate admission path.
pub struct Fence {
    origin: Arc<()>,
    tenant: Name,
    session: Session,
}

fn confirm_active_stamp(current: &Snapshot, expected: PolicyStamp) -> Result<(), Error> {
    if current.active_stamp() != Some(expected) {
        return Err(Error::Rejected);
    }
    Ok(())
}

struct NativeRow {
    row: NonZeroU64,
    version: NonZeroU64,
    fields: Vec<Scalar>,
}

fn authorized(allowed: &dyn Fn() -> bool) -> Result<(), Error> {
    if allowed() {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

fn guarded_result<T>(
    allowed: &dyn Fn() -> bool,
    decode: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    authorized(allowed)?;
    let result = decode();
    authorized(allowed)?;
    result
}

/// Original request identity retained independently of the disposition.
pub struct AdviceLookup<'a> {
    pub intent: &'a horizon_core::advisory::IntentBinding,
    pub nonce: [u8; 16],
    pub application_key: [u8; 32],
    pub region_key: [u8; 32],
    pub admitted_at_seconds: u64,
}

impl AdviceLookup<'_> {
    /// Exact Auth target for this original request and the independently
    /// observed policy stamp. No decision is input and no authority is implied.
    pub fn authorization_digest(
        &self,
        tenant: &Name,
        principal: &Name,
        stamp: PolicyStamp,
    ) -> Result<[u8; 32], Error> {
        let version = revision(&stamp, true)?;
        let (key, mut evidence) = wrapped_material(
            tenant,
            &self.receipt(RecordedDecision::PolicyEligibleAdvisory),
        )?;
        // Exclude only the disposition tag. The rest is the native receipt
        // identity; neither stored disposition may change this Auth target.
        evidence.pop().ok_or(Error::InvalidManifest)?;
        let mut hash = Sha256::new();
        hash.update(b"HZREG001");
        for field in [principal.as_str().as_bytes(), key.as_bytes(), &evidence] {
            let len = u32::try_from(field.len()).map_err(|_| Error::InvalidManifest)?;
            hash.update(len.to_be_bytes());
            hash.update(field);
        }
        hash.update(version.to_be_bytes());
        hash.update(stamp.fingerprint);
        Ok(hash.finalize().into())
    }

    fn receipt(&self, decision: RecordedDecision) -> Receipt<'_> {
        Receipt {
            intent: self.intent,
            admission_nonce: self.nonce,
            application_key: self.application_key,
            region_key: self.region_key,
            admitted_at_seconds: self.admitted_at_seconds,
            decision,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdviceEvidence {
    NotObserved,
    Recorded(RecordedDecision),
    Conflicting,
}

/// Trusted time and independent Auth/placement checks for one submission.
pub struct AdviceObservation<'a> {
    pub clock: &'a dyn Fn() -> Option<u64>,
    pub allowed: &'a dyn Fn() -> bool,
}

fn freshness_guard(
    admitted: u64,
    deadline: u64,
    control: AdviceObservation<'_>,
) -> impl Fn() -> bool + '_ {
    let last = std::cell::Cell::new(admitted);
    let closed = std::cell::Cell::new(false);
    move || {
        if closed.get() {
            return false;
        }
        let ok = (control.allowed)()
            && (control.clock)().is_some_and(|now| {
                if now >= deadline || now < last.get() {
                    return false;
                }
                last.set(now);
                true
            });
        closed.set(!ok);
        ok
    }
}

impl Fence {
    /// Scope/profile must be supplied by trusted Central operator configuration.
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        let session = open_private_table(endpoint, TABLE, SCHEMA.len())?;
        Ok(Self {
            origin: Arc::new(()),
            tenant,
            session,
        })
    }

    /// Socket of the bound private session, never its signing seed.
    pub fn socket_path(&self) -> &Path {
        &self.session.endpoint().socket
    }

    /// Bootstrap blocked: a producer must explicitly install current policy.
    pub fn provision(&self, id: [u8; 16], row: NonZeroU64, zone: &ZoneKey) -> Result<u64, Error> {
        request_id(id)?;
        let key = policy_key(&self.tenant, zone)?;
        let blocked = PolicyValue {
            stamp: PolicyStamp {
                revision: NonZeroU64::MIN,
                fingerprint: [0; 32],
            },
            active: false,
        };
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &policy_fields(&key, &blocked)?,
            },
        ))
    }

    pub fn load(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        zone: &ZoneKey,
    ) -> Result<Option<Snapshot>, Error> {
        self.load_while(locate_id, read_id, zone, &|| true)
    }

    pub fn load_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        zone: &ZoneKey,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Snapshot>, Error> {
        let key = policy_key(&self.tenant, zone)?;
        let Some(row) = self.read_row(locate_id, read_id, &key, allowed)? else {
            return Ok(None);
        };
        let policy = guarded_result(allowed, || decode_policy(&key, &row.fields))?;
        Ok(Some(Snapshot {
            origin: self.origin.clone(),
            zone: zone.clone(),
            row: row.row,
            row_version: row.version,
            policy,
        }))
    }

    /// Before asking Auth or evaluating policy, check that the loaded
    /// snapshot belongs to this exact enrolled session and destination.
    /// This is an offline provenance check; a later CAS is still mandatory.
    pub fn check_snapshot(
        &self,
        current: &Snapshot,
        used: PolicyStamp,
        destination: &ZoneKey,
    ) -> Result<(), Error> {
        check_binding(&self.origin, current, used, destination)
    }

    /// Guard a separate read or write with a fresh observation of the
    /// exact approved stamp. This is not an atomic check on another table.
    /// Ignore incidental native row version changes from same-policy nonce
    /// commits; a withdrawn or different business stamp is never accepted.
    pub fn confirm_stamp_while(
        &self,
        ids: [[u8; 16]; 2],
        zone: &ZoneKey,
        expected: PolicyStamp,
        allowed: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        revision(&expected, true)?;
        let current = self
            .load_while(ids[0], ids[1], zone, allowed)?
            .ok_or(Error::Rejected)?;
        confirm_active_stamp(&current, expected)
    }

    /// Install the digest of a complete snapshot, or pass None to block. Both
    /// use the same row CAS as nonce writes and advance the business revision.
    /// A broken or disconnected producer must not keep a stale stamp active.
    pub fn publish(
        &self,
        id: [u8; 16],
        current: &Snapshot,
        authoritative_digest: Option<[u8; 32]>,
    ) -> Result<u64, Error> {
        self.publish_while(id, current, &current.zone, authoritative_digest, &|| true)
    }

    /// Publish only if the independent producer still controls this exact
    /// destination. A loss of authority after an acknowledged CAS makes the
    /// outcome unknown to the caller; reconcile by a fresh guarded read.
    pub fn publish_while(
        &self,
        id: [u8; 16],
        current: &Snapshot,
        destination: &ZoneKey,
        authoritative_digest: Option<[u8; 32]>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        let previous = update_base(&self.origin, current, destination)?;
        let next = successor(previous, authoritative_digest)?;
        self.publish_value(id, current, destination, next, allowed)
    }

    /// Install a verified producer declaration only at exactly the signed
    /// next business revision. Do not rebase signed bytes onto a newer row.
    pub fn publish_stamp_while(
        &self,
        id: [u8; 16],
        current: &Snapshot,
        destination: &ZoneKey,
        signed: PolicyStamp,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        let previous = update_base(&self.origin, current, destination)?;
        let next = signed_successor(previous, signed)?;
        self.publish_value(id, current, destination, next, allowed)
    }

    fn publish_value(
        &self,
        id: [u8; 16],
        current: &Snapshot,
        destination: &ZoneKey,
        next: PolicyValue,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        let key = policy_key(&self.tenant, destination)?;
        let values = policy_fields(&key, &next)?;
        submit_while(allowed, || {
            mutation(self.session.submit(
                id,
                &Operation::Update {
                    row: current.row.get(),
                    version: current.row_version.get(),
                    values: &values,
                },
            ))
        })
    }

    /// Record the result of a trusted policy evaluation *if* the exact active
    /// stamp is still current. This cannot replace the policy evaluation.
    /// One native commit includes the policy row CAS and unique nonce insert.
    /// No retry on ambiguity: inspect the original receipt with fresh IDs.
    pub fn record_checked(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        current: &Snapshot,
        stamp_used: PolicyStamp,
        receipt: &Receipt<'_>,
    ) -> Result<u64, Error> {
        self.record_checked_while(id, row, current, stamp_used, receipt, &|| true)
    }

    /// Carry the trusted caller's freshness/authority guard to both sides
    /// of the native nonce commit. An uncertain result must not be replayed.
    pub fn record_checked_while(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        current: &Snapshot,
        stamp_used: PolicyStamp,
        receipt: &Receipt<'_>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        self.check_snapshot(current, stamp_used, &receipt.intent.scope.destination)?;
        let pk = policy_key(&self.tenant, &current.zone)?;
        let (rk, evidence) = wrapped_material(&self.tenant, receipt)?;
        let policy = policy_fields(&pk, &current.policy)?;
        let receipt = receipt_fields(&rk, &stamp_used, &evidence)?;
        let changes = pair(current, row, &policy, &receipt)?;
        submit_while(allowed, || {
            mutation(
                self.session
                    .submit(id, &Operation::Commit { changes: &changes }),
            )
        })
    }

    /// Write only a prepared regional outcome while the independently
    /// resolved policy stamp and its original 45-second deadline still
    /// permit the attempt. A missed deadline never grants a second attempt.
    pub fn record_advisory_while(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        current: &Snapshot,
        stamp_used: PolicyStamp,
        prepared: &PreparedAdvisory<'_>,
        control: AdviceObservation<'_>,
    ) -> Result<u64, Error> {
        let receipt = prepared.receipt();
        let guard = freshness_guard(receipt.admitted_at_seconds, prepared.deadline(), control);
        self.record_checked_while(id, row, current, stamp_used, receipt, &guard)
    }

    /// Equality here is historical storage evidence. NotFound does not prove
    /// that an in-flight mutation cannot commit. Neither result grants replay.
    pub fn inspect(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        stamp_used: PolicyStamp,
        receipt: &Receipt<'_>,
    ) -> Result<ReceiptState, Error> {
        self.inspect_while(locate_id, read_id, stamp_used, receipt, &|| true)
    }

    /// An expired authority must not release a nonce outcome or absence.
    pub fn inspect_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        stamp_used: PolicyStamp,
        receipt: &Receipt<'_>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<ReceiptState, Error> {
        let (key, evidence) = wrapped_material(&self.tenant, receipt)?;
        let _ = receipt_fields(&key, &stamp_used, &evidence)?;
        let Some(row) = self.read_row(locate_id, read_id, &key, allowed)? else {
            return Ok(ReceiptState::NotFound);
        };
        guarded_result(allowed, || {
            compare_receipt(&key, stamp_used, &evidence, &row.fields)
        })
    }

    /// With a fresh independent read grant, match either admissible historical
    /// disposition from one row read. This does not reevaluate policy, confirm
    /// absence of an in-flight write, or reissue an advisory.
    pub fn inspect_advisory_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        original_stamp: PolicyStamp,
        original: &AdviceLookup<'_>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<AdviceEvidence, Error> {
        let result_for = |decision| wrapped_material(&self.tenant, &original.receipt(decision));
        let (key, eligible) = result_for(RecordedDecision::PolicyEligibleAdvisory)?;
        let (_, not_ready) = result_for(RecordedDecision::WorkerNotReady)?;
        let _ = receipt_fields(&key, &original_stamp, &eligible)?;
        let Some(row) = self.read_row(locate_id, read_id, &key, allowed)? else {
            return Ok(AdviceEvidence::NotObserved);
        };
        guarded_result(allowed, || {
            classify_advisory(&key, original_stamp, &eligible, &not_ready, &row.fields)
        })
    }

    fn read_row(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        key: &str,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<NativeRow>, Error> {
        read_ids(locate_id, read_id)?;
        guarded_lookup(
            allowed,
            || {
                self.session
                    .locate(locate_id, 0, ScalarRef::Text(key))
                    .map_err(read_error)
            },
            |row| {
                let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
                let Outcome::Data { version, bytes } = self
                    .session
                    .read(read_id, row.get(), &COLUMNS)
                    .map_err(read_error)?
                else {
                    return Err(Error::UnexpectedReply);
                };
                let version = NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?;
                let fields = decode_scalars(&bytes).map_err(|_| Error::Schema)?;
                Ok(NativeRow {
                    row,
                    version,
                    fields,
                })
            },
        )
    }
}

fn policy_key(tenant: &Name, zone: &ZoneKey) -> Result<String, Error> {
    if tenant != &zone.tenant {
        return Err(Error::Scope);
    }
    Ok(format!("p|{}|{}", tenant.as_str(), zone.zone.as_str()))
}

fn wrapped_material(tenant: &Name, receipt: &Receipt<'_>) -> Result<(String, Vec<u8>), Error> {
    let (key, data) = material(tenant, receipt)?;
    Ok((format!("r|{key}"), data))
}

fn revision(stamp: &PolicyStamp, active: bool) -> Result<i64, Error> {
    if active == (stamp.fingerprint == [0; 32]) {
        return Err(Error::InvalidManifest);
    }
    i64::try_from(stamp.revision.get()).map_err(|_| Error::InvalidManifest)
}

fn successor(current: PolicyValue, digest: Option<[u8; 32]>) -> Result<PolicyValue, Error> {
    let next = current
        .stamp
        .revision
        .get()
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(Error::InvalidManifest)?;
    let active = digest.is_some();
    let stamp = PolicyStamp {
        revision: next,
        fingerprint: digest.unwrap_or([0; 32]),
    };
    revision(&stamp, active)?;
    Ok(PolicyValue { stamp, active })
}

fn signed_successor(previous: PolicyValue, signed: PolicyStamp) -> Result<PolicyValue, Error> {
    let next = successor(previous, Some(signed.fingerprint))?;
    if next.stamp != signed {
        return Err(Error::Rejected);
    }
    Ok(next)
}

fn update_base(
    origin: &Arc<()>,
    snapshot: &Snapshot,
    destination: &ZoneKey,
) -> Result<PolicyValue, Error> {
    ensure_origin(origin, &snapshot.origin)?;
    if &snapshot.zone != destination {
        return Err(Error::Scope);
    }
    Ok(snapshot.policy)
}

fn check_binding(
    origin: &Arc<()>,
    current: &Snapshot,
    used: PolicyStamp,
    zone: &ZoneKey,
) -> Result<(), Error> {
    update_base(origin, current, zone)?;
    check(current, used, zone)
}

fn check(current: &Snapshot, used: PolicyStamp, zone: &ZoneKey) -> Result<(), Error> {
    if &current.zone != zone {
        return Err(Error::Scope);
    }
    if !current.policy.active {
        return Err(Error::Withdrawn);
    }
    if current.policy.stamp != used {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn policy_fields<'a>(key: &'a str, value: &'a PolicyValue) -> Result<[ScalarRef<'a>; 5], Error> {
    Ok([
        ScalarRef::Text(key),
        ScalarRef::Integer(revision(&value.stamp, value.active)?),
        ScalarRef::Bytes(&value.stamp.fingerprint),
        ScalarRef::Boolean(value.active),
        ScalarRef::Bytes(&[]),
    ])
}

fn receipt_fields<'a>(
    key: &'a str,
    stamp: &'a PolicyStamp,
    bytes: &'a [u8],
) -> Result<[ScalarRef<'a>; 5], Error> {
    Ok([
        ScalarRef::Text(key),
        ScalarRef::Integer(revision(stamp, true)?),
        ScalarRef::Bytes(&stamp.fingerprint),
        ScalarRef::Boolean(true),
        ScalarRef::Bytes(bytes),
    ])
}

fn parse<'a>(key: &str, fields: &'a [Scalar]) -> Result<(PolicyValue, &'a [u8]), Error> {
    let [Scalar::Text(found), Scalar::Integer(rev), Scalar::Bytes(fingerprint), Scalar::Boolean(active), Scalar::Bytes(data)] =
        fields
    else {
        return Err(Error::Schema);
    };
    if found != key {
        return Err(Error::Scope);
    }
    let stamp = PolicyStamp {
        revision: u64::try_from(*rev)
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(Error::Schema)?,
        fingerprint: fingerprint
            .as_slice()
            .try_into()
            .map_err(|_| Error::Schema)?,
    };
    revision(&stamp, *active).map_err(|_| Error::Schema)?;
    Ok((
        PolicyValue {
            stamp,
            active: *active,
        },
        data,
    ))
}

fn decode_policy(key: &str, fields: &[Scalar]) -> Result<PolicyValue, Error> {
    let (value, body) = parse(key, fields)?;
    if !body.is_empty() {
        return Err(Error::Schema);
    }
    Ok(value)
}

fn compare_receipt(
    key: &str,
    stamp: PolicyStamp,
    evidence: &[u8],
    fields: &[Scalar],
) -> Result<ReceiptState, Error> {
    let (value, body) = parse(key, fields)?;
    if !value.active || !body.starts_with(b"HZNR\x01") {
        return Err(Error::Schema);
    }
    if value.stamp == stamp && body == evidence {
        Ok(ReceiptState::Exact)
    } else {
        Ok(ReceiptState::Conflicting)
    }
}

fn classify_advisory(
    key: &str,
    stamp: PolicyStamp,
    eligible: &[u8],
    not_ready: &[u8],
    fields: &[Scalar],
) -> Result<AdviceEvidence, Error> {
    for (evidence, decision) in [
        (eligible, RecordedDecision::PolicyEligibleAdvisory),
        (not_ready, RecordedDecision::WorkerNotReady),
    ] {
        if compare_receipt(key, stamp, evidence, fields)? == ReceiptState::Exact {
            return Ok(AdviceEvidence::Recorded(decision));
        }
    }
    Ok(AdviceEvidence::Conflicting)
}

fn pair<'a>(
    current: &Snapshot,
    receipt_row: NonZeroU64,
    policy: &'a [ScalarRef<'a>],
    receipt: &'a [ScalarRef<'a>],
) -> Result<[Change<'a>; 2], Error> {
    let update = Change::Update {
        row: current.row.get(),
        version: current.row_version.get(),
        values: policy,
    };
    let insert = Change::Insert {
        row: receipt_row.get(),
        values: receipt,
    };
    match current.row.cmp(&receipt_row) {
        std::cmp::Ordering::Less => Ok([update, insert]),
        std::cmp::Ordering::Greater => Ok([insert, update]),
        std::cmp::Ordering::Equal => Err(Error::InvalidManifest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_publication_cannot_skip_replay_or_rebase_the_policy_revision() {
        let current = PolicyValue {
            stamp: PolicyStamp {
                revision: NonZeroU64::new(7).unwrap(),
                fingerprint: [7; 32],
            },
            active: true,
        };
        let next = PolicyStamp {
            revision: NonZeroU64::new(8).unwrap(),
            fingerprint: [8; 32],
        };
        let advanced = signed_successor(current, next).unwrap();
        assert_eq!(advanced.stamp, next);
        assert_eq!(signed_successor(advanced, next), Err(Error::Rejected));
        assert_eq!(
            signed_successor(current, current.stamp),
            Err(Error::Rejected)
        );
        assert_eq!(
            signed_successor(
                current,
                PolicyStamp {
                    revision: NonZeroU64::new(9).unwrap(),
                    ..next
                }
            ),
            Err(Error::Rejected)
        );
        assert_eq!(
            signed_successor(
                current,
                PolicyStamp {
                    fingerprint: [0; 32],
                    ..next
                }
            ),
            Err(Error::InvalidManifest)
        );
    }

    #[test]
    fn policy_publication_cannot_cross_destination_or_release_after_revocation() {
        let zone = ZoneKey {
            tenant: Name::parse("tenant").unwrap(),
            zone: Name::parse("east").unwrap(),
        };
        let origin = Arc::new(());
        let policy = PolicyValue {
            stamp: PolicyStamp {
                revision: NonZeroU64::MIN,
                fingerprint: [0; 32],
            },
            active: false,
        };
        let snapshot = Snapshot {
            origin: origin.clone(),
            zone: zone.clone(),
            row: NonZeroU64::MIN,
            row_version: NonZeroU64::MIN,
            policy,
        };
        let other = ZoneKey {
            zone: Name::parse("west").unwrap(),
            ..zone.clone()
        };
        assert_eq!(update_base(&origin, &snapshot, &other), Err(Error::Scope));
        assert!(update_base(&Arc::new(()), &snapshot, &zone).is_err());
        let active = successor(
            update_base(&origin, &snapshot, &zone).unwrap(),
            Some([7; 32]),
        )
        .unwrap();
        assert!(active.active);
        assert_eq!(active.stamp.revision.get(), 2);

        let live = std::cell::Cell::new(false);
        let allowed = || live.get();
        assert_eq!(
            submit_while(&allowed, || panic!("publish with revoked authority")),
            Err(Error::Rejected)
        );
        live.set(true);
        assert_eq!(
            submit_while(&allowed, || {
                live.set(false);
                Ok(8)
            }),
            Err(Error::MutationUnknown)
        );
    }

    #[test]
    fn policy_and_receipt_decoders_cannot_disclose_a_result_after_authority_loss() {
        let active = std::cell::Cell::new(false);
        let allowed = || active.get();
        assert_eq!(
            guarded_result::<()>(&allowed, || panic!("decode without authority")),
            Err(Error::Rejected)
        );
        for result in [Ok(AdviceEvidence::NotObserved), Err(Error::Schema)] {
            active.set(true);
            assert_eq!(
                guarded_result(&allowed, || {
                    active.set(false);
                    result
                }),
                Err(Error::Rejected)
            );
        }
        active.set(true);
        assert_eq!(
            guarded_result(&allowed, || Ok(AdviceEvidence::Conflicting)),
            Ok(AdviceEvidence::Conflicting)
        );
    }

    #[test]
    fn equal_stamps_do_not_equate_a_different_session_or_zone() {
        let zone = ZoneKey {
            tenant: Name::parse("tenant").unwrap(),
            zone: Name::parse("east").unwrap(),
        };
        let origin = Arc::new(());
        let stamp = PolicyStamp {
            revision: NonZeroU64::MIN,
            fingerprint: [7; 32],
        };
        let snap = Snapshot {
            origin: origin.clone(),
            zone: zone.clone(),
            row: NonZeroU64::MIN,
            row_version: NonZeroU64::MIN,
            policy: PolicyValue {
                stamp,
                active: true,
            },
        };
        assert_eq!(check_binding(&origin, &snap, stamp, &zone), Ok(()));
        assert!(check_binding(&Arc::new(()), &snap, stamp, &zone).is_err());
        let other = ZoneKey {
            zone: Name::parse("west").unwrap(),
            ..zone.clone()
        };
        assert_eq!(
            check_binding(&origin, &snap, stamp, &other),
            Err(Error::Scope)
        );
    }

    #[test]
    fn regional_auth_target_binds_exact_original_request_and_policy_stamp() {
        let intent = intent();
        let prior = receipt(&intent);
        let lookup = AdviceLookup {
            intent: &intent,
            nonce: prior.admission_nonce,
            application_key: prior.application_key,
            region_key: prior.region_key,
            admitted_at_seconds: prior.admitted_at_seconds,
        };
        let stamp = active().active_stamp().unwrap();
        let tenant = &intent.scope.destination.tenant;
        let principal = name("regional-agent");
        let build = |item: &AdviceLookup<'_>| {
            item.authorization_digest(tenant, &principal, stamp)
                .unwrap()
        };
        let original = build(&lookup);
        assert_ne!(
            original,
            build(&AdviceLookup {
                nonce: [9; 16],
                ..lookup
            })
        );
        assert_ne!(
            original,
            build(&AdviceLookup {
                region_key: [9; 32],
                ..lookup
            })
        );
        assert_ne!(
            original,
            build(&AdviceLookup {
                application_key: [8; 32],
                ..lookup
            })
        );
        assert_ne!(
            original,
            build(&AdviceLookup {
                admitted_at_seconds: lookup.admitted_at_seconds + 1,
                ..lookup
            })
        );
        let mut changed = intent.clone();
        changed.workflow_revision += 1;
        assert_ne!(
            original,
            build(&AdviceLookup {
                intent: &changed,
                ..lookup
            })
        );
        assert_ne!(
            original,
            lookup
                .authorization_digest(tenant, &name("another-agent"), stamp)
                .unwrap()
        );
        let changed_stamp = PolicyStamp {
            fingerprint: [14; 32],
            ..stamp
        };
        assert_ne!(
            original,
            lookup
                .authorization_digest(tenant, &principal, changed_stamp)
                .unwrap()
        );
        assert_eq!(
            lookup.authorization_digest(&name("foreign"), &principal, stamp),
            Err(Error::Scope)
        );
        let blocked = PolicyStamp {
            fingerprint: [0; 32],
            ..stamp
        };
        assert_eq!(
            lookup.authorization_digest(tenant, &principal, blocked),
            Err(Error::InvalidManifest)
        );
    }

    #[test]
    fn historical_disposition_recovery_requires_the_exact_stamp_and_evidence() {
        let stamp = PolicyStamp {
            revision: NonZeroU64::MIN,
            fingerprint: [7; 32],
        };
        let key = "r|tenant|zone|nonce";
        let eligible = b"HZNR\x01exact-eligible";
        let not_ready = b"HZNR\x01exact-not-ready";
        let values = |body: &[u8]| {
            [
                Scalar::Text(key.into()),
                Scalar::Integer(1),
                Scalar::Bytes(vec![7; 32]),
                Scalar::Boolean(true),
                Scalar::Bytes(body.to_vec()),
            ]
        };
        let read = |body: &[u8], observed| {
            classify_advisory(key, observed, eligible, not_ready, &values(body))
        };
        assert_eq!(
            read(eligible, stamp),
            Ok(AdviceEvidence::Recorded(
                RecordedDecision::PolicyEligibleAdvisory
            ))
        );
        assert_eq!(
            read(not_ready, stamp),
            Ok(AdviceEvidence::Recorded(RecordedDecision::WorkerNotReady))
        );
        assert_eq!(
            read(
                not_ready,
                PolicyStamp {
                    fingerprint: [8; 32],
                    ..stamp
                }
            ),
            Ok(AdviceEvidence::Conflicting)
        );
        assert_eq!(
            read(b"HZNR\x01another-attempt", stamp),
            Ok(AdviceEvidence::Conflicting)
        );
        assert_eq!(read(b"not-a-receipt", stamp), Err(Error::Schema));
    }

    #[test]
    fn prepared_attempt_cannot_outlive_its_original_deadline_or_revive() {
        use std::cell::Cell;
        let now = Cell::new(Some(143));
        let permit = Cell::new(true);
        let clock = || now.get();
        let allowed = || permit.get();
        let build = || {
            freshness_guard(
                142,
                145,
                AdviceObservation {
                    clock: &clock,
                    allowed: &allowed,
                },
            )
        };
        let check = build();
        assert!(check());
        now.set(Some(145));
        assert!(!check());
        now.set(Some(144));
        assert!(!check());
        let check = build();
        assert!(check());
        now.set(Some(143));
        assert!(!check());
        now.set(Some(144));
        assert!(!check());
        let check = build();
        permit.set(false);
        assert!(!check());
        permit.set(true);
        assert!(!check());
        let check = build();
        now.set(None);
        assert!(!check());
    }

    #[test]
    fn guarded_nonce_update_never_repeats_or_releases_late_success() {
        use std::cell::Cell;
        let alive = Cell::new(false);
        let writes = Cell::new(0);
        let guard = || alive.get();
        let write = || {
            writes.set(writes.get() + 1);
            alive.set(false);
            Ok(7)
        };
        assert_eq!(submit_while(&guard, write), Err(Error::Rejected));
        assert_eq!(writes.get(), 0);
        alive.set(true);
        assert_eq!(submit_while(&guard, write), Err(Error::MutationUnknown));
        assert_eq!(writes.get(), 1);
        alive.set(true);
        assert_eq!(
            submit_while(&guard, || Err(Error::MutationUnknown)),
            Err(Error::MutationUnknown)
        );
        assert_eq!(submit_while(&guard, || Ok(9)), Ok(9));
    }

    use crate::nonce::RecordedDecision;
    use horizon_core::{
        advisory::{IntentBinding, OperationName, OperationScope, WorkerClass},
        catalogue::{AppKey, ServiceKey},
    };
    fn name(n: &str) -> Name {
        Name::parse(n).unwrap()
    }
    fn zone(n: &str) -> ZoneKey {
        ZoneKey {
            tenant: name("owner"),
            zone: name(n),
        }
    }
    #[test]
    fn separate_observation_compares_business_stamp_and_refuses_withdrawal() {
        let mut current = active();
        let expected = current.active_stamp().unwrap();
        assert_eq!(confirm_active_stamp(&current, expected), Ok(()));
        current.row_version = NonZeroU64::new(95).unwrap();
        assert_eq!(confirm_active_stamp(&current, expected), Ok(()));
        current.policy.stamp.fingerprint = [99; 32];
        assert_eq!(
            confirm_active_stamp(&current, expected),
            Err(Error::Rejected)
        );
        current.policy.stamp = expected;
        current.policy.active = false;
        assert_eq!(
            confirm_active_stamp(&current, expected),
            Err(Error::Rejected)
        );
    }

    fn active() -> Snapshot {
        Snapshot {
            origin: Arc::new(()),
            zone: zone("EU2"),
            row: NonZeroU64::new(42).unwrap(),
            row_version: NonZeroU64::new(9).unwrap(),
            policy: PolicyValue {
                stamp: PolicyStamp {
                    revision: NonZeroU64::MIN,
                    fingerprint: [1; 32],
                },
                active: true,
            },
        }
    }
    fn intent() -> IntentBinding {
        IntentBinding {
            scope: OperationScope {
                service: ServiceKey {
                    app: AppKey {
                        zone: zone("EU1"),
                        app: name("shop"),
                        deployment: name("one"),
                    },
                    service: name("inventory"),
                },
                destination: zone("EU2"),
                operation: OperationName::parse("list").unwrap(),
                worker_class: WorkerClass::ActionMcp,
            },
            intent_nonce: [3; 16],
            payload_sha256: [4; 32],
            catalogue_revision: 2,
            grant_revision: 3,
            workflow_revision: 4,
            worker: name("worker"),
        }
    }
    fn receipt(intent: &IntentBinding) -> Receipt<'_> {
        Receipt {
            admission_nonce: [2; 16],
            intent,
            application_key: [5; 32],
            region_key: [6; 32],
            admitted_at_seconds: 111,
            decision: RecordedDecision::PolicyEligibleAdvisory,
        }
    }

    #[test]
    fn stale_or_blocked_snapshot_and_wrong_region_deny() {
        let mut snapshot = active();
        let current = snapshot.active_stamp().unwrap();
        assert_eq!(check(&snapshot, current, &zone("EU2")), Ok(()));
        assert_eq!(check(&snapshot, current, &zone("US1")), Err(Error::Scope));
        let mut forged = current;
        forged.fingerprint = [2; 32];
        assert_eq!(
            check(&snapshot, forged, &snapshot.zone),
            Err(Error::Rejected)
        );
        snapshot.policy = successor(snapshot.policy, None).unwrap();
        assert_eq!(snapshot.active_stamp(), None);
        assert_eq!(
            check(&snapshot, current, &snapshot.zone),
            Err(Error::Withdrawn)
        );
        snapshot.policy = successor(snapshot.policy, Some(current.fingerprint)).unwrap();
        assert_eq!(snapshot.active_stamp().unwrap().revision.get(), 3);
        assert_eq!(
            check(&snapshot, current, &snapshot.zone),
            Err(Error::Rejected)
        );
        assert_eq!(
            successor(snapshot.policy, Some([0; 32])),
            Err(Error::InvalidManifest)
        );
        let max = PolicyValue {
            stamp: PolicyStamp {
                revision: NonZeroU64::new(i64::MAX as u64).unwrap(),
                fingerprint: [3; 32],
            },
            active: true,
        };
        assert_eq!(successor(max, Some([4; 32])), Err(Error::InvalidManifest));
    }

    #[test]
    fn key_is_regional_and_uses_the_admission_not_the_intent_nonce() {
        let mut i = intent();
        let tenant = name("owner");
        let (first, body) = wrapped_material(&tenant, &receipt(&i)).unwrap();
        i.intent_nonce = [7; 16];
        let (second, edited) = wrapped_material(&tenant, &receipt(&i)).unwrap();
        assert_eq!(first, second);
        assert_ne!(body, edited);
        assert!(first.starts_with("r|owner|EU2|"));
        assert_eq!(
            policy_key(&tenant, &i.scope.destination).unwrap(),
            "p|owner|EU2"
        );
        assert_eq!(
            wrapped_material(&name("other"), &receipt(&i)),
            Err(Error::Scope)
        );
    }

    #[test]
    fn batch_carries_current_row_version_and_immutable_receipt() {
        let p = active();
        let policy = policy_fields("policy", &p.policy).unwrap();
        let r = receipt_fields("receipt", &p.policy.stamp, b"HZNR\x01body").unwrap();
        let update = Change::Update {
            row: 42,
            version: 9,
            values: &policy,
        };
        for row in [1, 43] {
            let insert = Change::Insert { row, values: &r };
            let expected = if row < 42 {
                [insert, update]
            } else {
                [update, insert]
            };
            assert_eq!(
                pair(&p, NonZeroU64::new(row).unwrap(), &policy, &r),
                Ok(expected)
            );
        }
        assert_eq!(pair(&p, p.row, &policy, &r), Err(Error::InvalidManifest));
    }

    #[test]
    fn audit_receipt_binds_policy_exactly_and_is_not_a_policy_row() {
        let p = active();
        let stamp = p.policy.stamp;
        let evidence = b"HZNR\x01one";
        let r = [
            Scalar::Text("receipt".into()),
            Scalar::Integer(1),
            Scalar::Bytes(vec![1; 32]),
            Scalar::Boolean(true),
            Scalar::Bytes(evidence.to_vec()),
        ];
        assert_eq!(
            compare_receipt("receipt", stamp, evidence, &r),
            Ok(ReceiptState::Exact)
        );
        assert_eq!(
            compare_receipt("receipt", stamp, b"HZNR\x01two", &r),
            Ok(ReceiptState::Conflicting)
        );
        let changed = successor(p.policy, Some([2; 32])).unwrap().stamp;
        assert_eq!(
            compare_receipt("receipt", changed, evidence, &r),
            Ok(ReceiptState::Conflicting)
        );
        assert_eq!(
            compare_receipt("different", stamp, evidence, &r),
            Err(Error::Scope)
        );
        assert_eq!(decode_policy("receipt", &r), Err(Error::Schema));
    }
}
