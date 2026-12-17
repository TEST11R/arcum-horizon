//! Insert-only native receipt storage for regional preflight. This module
//! does not authenticate callers or atomically recheck authoritative policy.
use super::{
    mutation, open_private_table, read_error, read_ids, request_id, Error, Outcome, Scalar,
    ScalarRef, Session,
};
use horizon_core::{
    advisory::{evaluate_policy, Denial, IntentBinding, RegionalSnapshot, WorkerClass},
    catalogue::{Name, ZoneKey},
};
use libssdb::client::{decode_scalars, Operation};
use std::{fmt::Write, num::NonZeroU64, path::Path};

pub mod fenced;

pub const TABLE: &str = "horizon-nonces";
pub const SCHEMA: [&str; 2] = ["!text", "bytes"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordedDecision {
    PolicyEligibleAdvisory,
    WorkerNotReady,
}

/// Receipt identity only. Even an exact match cannot re-issue an advisory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptState {
    NotFound,
    Exact,
    Conflicting,
}

pub struct Receipt<'a> {
    pub admission_nonce: [u8; 16],
    pub intent: &'a IntentBinding,
    pub application_key: [u8; 32],
    pub region_key: [u8; 32],
    pub admitted_at_seconds: u64,
    pub decision: RecordedDecision,
}

/// Evidence constructed from a trusted current snapshot, never from a
/// caller-provided decision. It does not authenticate the snapshot or grant
/// transport, dispatch, or disclosure.
pub struct PreparedAdvisory<'a> {
    receipt: Receipt<'a>,
    deadline: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdvisoryPreparationError {
    InvalidNonce,
    InvalidTime,
    Policy(Denial),
}

pub fn prepare_advisory<'a>(
    intent: &'a IntentBinding,
    admission_nonce: [u8; 16],
    authenticated_region_key: [u8; 32],
    snapshot: RegionalSnapshot<'_>,
    now: u64,
) -> Result<PreparedAdvisory<'a>, AdvisoryPreparationError> {
    if admission_nonce == [0; 16] {
        return Err(AdvisoryPreparationError::InvalidNonce);
    }
    if !(1..=i64::MAX as u64).contains(&now) {
        return Err(AdvisoryPreparationError::InvalidTime);
    }
    let app = snapshot.current_app_key;
    let original_intent = snapshot.intent;
    let decision = match evaluate_policy(intent, authenticated_region_key, snapshot, now) {
        Ok(_) => RecordedDecision::PolicyEligibleAdvisory,
        Err(Denial::WorkerNotReady) => RecordedDecision::WorkerNotReady,
        Err(other) => return Err(AdvisoryPreparationError::Policy(other)),
    };
    let application_key = app.ok_or(AdvisoryPreparationError::Policy(
        Denial::ApplicationIdentity,
    ))?;
    Ok(PreparedAdvisory {
        deadline: original_intent
            .ok_or(AdvisoryPreparationError::Policy(
                Denial::MissingOrLegacyIntent,
            ))?
            .expires_before()
            .map_err(AdvisoryPreparationError::Policy)?,
        receipt: Receipt {
            admission_nonce,
            intent,
            application_key,
            region_key: authenticated_region_key,
            admitted_at_seconds: now,
            decision,
        },
    })
}

impl PreparedAdvisory<'_> {
    /// Exact receipt for reconciliation. Seeing a prepared receipt does not
    /// establish a native write, and a historical match does not reissue it.
    /// Exclusive deadline for native I/O guarding this prepared outcome.
    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    pub fn receipt(&self) -> &Receipt<'_> {
        &self.receipt
    }
}

pub struct Journal {
    tenant: Name,
    session: Session,
}

impl Journal {
    /// The operator must bind this endpoint to a private Central enrollment
    /// provisioned for this tenant. Do not take either field from a request.
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        let session = open_private_table(endpoint, TABLE, SCHEMA.len())?;
        Ok(Self { tenant, session })
    }

    /// Low-level insert only. A trusted allocator supplies the row and request
    /// IDs; neither is a substitute for the unique (tenant, region, nonce) key.
    /// Never replay this mutation on error. Inspect with fresh read IDs instead.
    pub fn insert(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        receipt: &Receipt<'_>,
    ) -> Result<u64, Error> {
        request_id(id)?;
        let (key, bytes) = material(&self.tenant, receipt)?;
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &[ScalarRef::Text(&key), ScalarRef::Bytes(&bytes)],
            },
        ))
    }

    /// Read-only reconciliation. A missing row is not permission to retry an
    /// ambiguous mutation: the original writer may still be completing it.
    pub fn inspect(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        receipt: &Receipt<'_>,
    ) -> Result<ReceiptState, Error> {
        read_ids(locate_id, read_id)?;
        let (key, bytes) = material(&self.tenant, receipt)?;
        let Some(row) = self
            .session
            .locate(locate_id, 0, ScalarRef::Text(&key))
            .map_err(read_error)?
        else {
            return Ok(ReceiptState::NotFound);
        };
        let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
        let Outcome::Data {
            version,
            bytes: actual,
        } = self
            .session
            .read(read_id, row.get(), &[0, 1])
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        compare(
            &key,
            &bytes,
            version,
            &decode_scalars(&actual).map_err(|_| Error::Schema)?,
        )
    }
}

fn nonce_key(tenant: &Name, destination: &ZoneKey, nonce: [u8; 16]) -> Result<String, Error> {
    if tenant != &destination.tenant {
        return Err(Error::Scope);
    }
    if nonce == [0; 16] {
        return Err(Error::InvalidManifest);
    }
    let mut key = format!("{}|{}|", tenant.as_str(), destination.zone.as_str());
    for byte in nonce {
        write!(&mut key, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(key)
}

fn material(tenant: &Name, receipt: &Receipt<'_>) -> Result<(String, Vec<u8>), Error> {
    let b = receipt.intent;
    let s = &b.scope;
    let service = &s.service;
    let key = nonce_key(tenant, &s.destination, receipt.admission_nonce)?;
    if &service.app.zone.tenant != tenant {
        return Err(Error::Scope);
    }
    b.check_shape().map_err(|_| Error::InvalidManifest)?;
    if receipt.application_key == [0; 32]
        || receipt.region_key == [0; 32]
        || !(1..=i64::MAX as u64).contains(&receipt.admitted_at_seconds)
    {
        return Err(Error::InvalidManifest);
    }
    let mut out = Vec::from(b"HZNR\x01".as_slice());
    // This byte format is internal evidence, not an executable bearer ticket.
    for field in [
        service.app.zone.zone.as_str(),
        service.app.app.as_str(),
        service.app.deployment.as_str(),
        service.service.as_str(),
        s.operation.as_str(),
        b.worker.as_str(),
    ] {
        out.push(u8::try_from(field.len()).map_err(|_| Error::InvalidManifest)?);
        out.extend_from_slice(field.as_bytes());
    }
    out.push(match s.worker_class {
        WorkerClass::Transport => 1,
        WorkerClass::Passenger => 2,
        WorkerClass::PassengerPlus => 3,
        WorkerClass::Shield => 4,
        WorkerClass::ActionMcp => 5,
        WorkerClass::Custom => 6,
    });
    out.extend_from_slice(&b.intent_nonce);
    out.extend_from_slice(&b.payload_sha256);
    for revision in [b.catalogue_revision, b.grant_revision, b.workflow_revision] {
        out.extend_from_slice(&revision.to_be_bytes());
    }
    out.extend_from_slice(&receipt.application_key);
    out.extend_from_slice(&receipt.region_key);
    out.extend_from_slice(&receipt.admitted_at_seconds.to_be_bytes());
    out.push(match receipt.decision {
        RecordedDecision::PolicyEligibleAdvisory => 1,
        RecordedDecision::WorkerNotReady => 2,
    });
    Ok((key, out))
}

fn compare(
    key: &str,
    expected: &[u8],
    version: u64,
    values: &[Scalar],
) -> Result<ReceiptState, Error> {
    let [Scalar::Text(stored_key), Scalar::Bytes(stored)] = values else {
        return Err(Error::Schema);
    };
    if version == 0 || !stored.starts_with(b"HZNR\x01") {
        return Err(Error::Schema);
    }
    if stored_key != key {
        return Err(Error::Scope);
    }
    if stored == expected {
        Ok(ReceiptState::Exact)
    } else {
        Ok(ReceiptState::Conflicting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{
        advisory::{OperationName, OperationScope},
        catalogue::{AppKey, ServiceKey},
    };

    fn name(name: &str) -> Name {
        Name::parse(name).unwrap()
    }

    fn binding() -> IntentBinding {
        IntentBinding {
            scope: OperationScope {
                service: ServiceKey {
                    app: AppKey {
                        zone: ZoneKey {
                            tenant: name("tenant-a"),
                            zone: name("source"),
                        },
                        app: name("shop"),
                        deployment: name("one"),
                    },
                    service: name("items"),
                },
                destination: ZoneKey {
                    tenant: name("tenant-a"),
                    zone: name("EU1"),
                },
                operation: OperationName::parse("GET /items").unwrap(),
                worker_class: WorkerClass::Transport,
            },
            intent_nonce: [1; 16],
            payload_sha256: [2; 32],
            catalogue_revision: 3,
            grant_revision: 4,
            workflow_revision: 5,
            worker: name("worker-a"),
        }
    }

    fn receipt(intent: &IntentBinding) -> Receipt<'_> {
        Receipt {
            admission_nonce: [0xab; 16],
            intent,
            application_key: [7; 32],
            region_key: [8; 32],
            admitted_at_seconds: 123,
            decision: RecordedDecision::PolicyEligibleAdvisory,
        }
    }

    #[test]
    fn archived_regional_advisory_distinguishes_not_ready_from_rejected() {
        use horizon_core::{
            advisory::{CurrentGrant, CurrentService, CurrentWorker, RecordedIntent},
            catalogue::Protocol,
        };
        let b = binding();
        let stored = RecordedIntent {
            binding: b.clone(),
            app_key: [7; 32],
            created_at_seconds: 100,
            payload_bytes: 64,
            eligible: true,
        };
        let operations = [b.scope.operation.clone()].into_iter().collect();
        let snapshot = |ready| RegionalSnapshot {
            current_app_key: Some(stored.app_key),
            destination: &b.scope.destination,
            current_region_key: Some([8; 32]),
            intent: Some(&stored),
            service: Some(CurrentService {
                key: &b.scope.service,
                operations: &operations,
                protocol: Protocol::Http,
                revision: b.catalogue_revision,
                max_payload_bytes: 64,
            }),
            grant: Some(CurrentGrant {
                scope: &b.scope,
                revision: b.grant_revision,
                active: true,
            }),
            worker: Some(CurrentWorker {
                scope: &b.scope,
                worker: &b.worker,
                workflow_revision: b.workflow_revision,
                ready,
            }),
        };
        let prepare = |ready, now| prepare_advisory(&b, [5; 16], [8; 32], snapshot(ready), now);
        let ready = prepare(true, 144).unwrap();
        let denied = prepare(false, 144).unwrap();
        assert_eq!(
            ready.receipt().decision,
            RecordedDecision::PolicyEligibleAdvisory
        );
        assert_eq!(denied.receipt().decision, RecordedDecision::WorkerNotReady);
        assert_eq!(ready.receipt().application_key, stored.app_key);
        let tenant = &b.scope.destination.tenant;
        let (key, evidence) = material(tenant, ready.receipt()).unwrap();
        let (same, changed) = material(tenant, denied.receipt()).unwrap();
        assert_eq!(key, same);
        assert_ne!(evidence, changed);
        assert!(matches!(
            prepare(false, 145),
            Err(AdvisoryPreparationError::Policy(Denial::IntentTime))
        ));
        let mut changed = snapshot(false);
        changed.grant.as_mut().unwrap().active = false;
        assert!(matches!(
            prepare_advisory(&b, [5; 16], [8; 32], changed, 140),
            Err(AdvisoryPreparationError::Policy(Denial::GrantChanged))
        ));
        assert!(matches!(
            prepare_advisory(&b, [5; 16], [9; 32], snapshot(false), 140),
            Err(AdvisoryPreparationError::Policy(Denial::RegionalIdentity))
        ));
    }

    #[test]
    fn native_ids_are_nonzero_and_read_phases_cannot_share_an_id() {
        assert_eq!(request_id([0; 16]), Err(Error::Rejected));
        assert_eq!(request_id([1; 16]), Ok(()));
        for (locate, read) in [([0; 16], [1; 16]), ([1; 16], [0; 16]), ([2; 16], [2; 16])] {
            assert_eq!(read_ids(locate, read), Err(Error::Rejected));
        }
        assert_eq!(read_ids([1; 16], [2; 16]), Ok(()));
    }

    #[test]
    fn unique_index_binds_region_and_admission_nonce_not_the_intent() {
        let tenant = name("tenant-a");
        let mut b = binding();
        let (key, bytes) = material(&tenant, &receipt(&b)).unwrap();
        assert_eq!(key, format!("tenant-a|EU1|{}", "ab".repeat(16)));
        b.intent_nonce[0] = 0;
        let (reused, other) = material(&tenant, &receipt(&b)).unwrap();
        assert_eq!(key, reused);
        assert_ne!(bytes, other);
        b.scope.destination.zone = name("EU2");
        assert_ne!(key, material(&tenant, &receipt(&b)).unwrap().0);
        let mut another = receipt(&b);
        another.admission_nonce[0] = 0;
        assert_ne!(
            material(&tenant, &another).unwrap().0,
            material(&tenant, &receipt(&b)).unwrap().0
        );
    }

    #[test]
    fn both_source_and_destination_require_the_enrolled_tenant() {
        let tenant = name("tenant-a");
        let mut b = binding();
        b.scope.destination.tenant = name("tenant-b");
        assert_eq!(material(&tenant, &receipt(&b)), Err(Error::Scope));
        b.scope.destination.tenant = tenant.clone();
        b.scope.service.app.zone.tenant = name("tenant-b");
        assert_eq!(material(&tenant, &receipt(&b)), Err(Error::Scope));
    }

    #[test]
    fn audit_decision_and_revisions_are_not_replay_scope() {
        let tenant = name("tenant-a");
        let mut b = binding();
        let (key, expected) = material(&tenant, &receipt(&b)).unwrap();
        let mut different = receipt(&b);
        different.decision = RecordedDecision::WorkerNotReady;
        let (same, bytes) = material(&tenant, &different).unwrap();
        assert_eq!(same, key);
        assert_ne!(bytes, expected);
        b.grant_revision += 1;
        assert_ne!(material(&tenant, &receipt(&b)).unwrap().1, expected);
        b.workflow_revision = i64::MAX as u64 + 1;
        assert_eq!(material(&tenant, &receipt(&b)), Err(Error::InvalidManifest));
    }

    #[test]
    fn uninitialized_regional_admission_never_yields_receipt_bytes() {
        let tenant = name("tenant-a");
        let b = binding();
        for field in 0..5 {
            let mut candidate = receipt(&b);
            match field {
                0 => candidate.admission_nonce = [0; 16],
                1 => candidate.application_key = [0; 32],
                2 => candidate.region_key = [0; 32],
                3 => candidate.admitted_at_seconds = 0,
                _ => candidate.admitted_at_seconds = u64::MAX,
            }
            assert_eq!(material(&tenant, &candidate), Err(Error::InvalidManifest));
        }
        let mut invalid = b;
        invalid.payload_sha256 = [0; 32];
        assert_eq!(
            material(&tenant, &receipt(&invalid)),
            Err(Error::InvalidManifest)
        );
    }

    #[test]
    fn reconciliation_checks_exact_bytes_and_fails_closed_on_wrong_row() {
        let b = binding();
        let r = receipt(&b);
        let (key, bytes) = material(&name("tenant-a"), &r).unwrap();
        let vals = [Scalar::Text(key.clone()), Scalar::Bytes(bytes.clone())];
        assert_eq!(compare(&key, &bytes, 1, &vals), Ok(ReceiptState::Exact));
        let mut conflicting = bytes.clone();
        *conflicting.last_mut().unwrap() = 2;
        assert_eq!(
            compare(&key, &conflicting, 1, &vals),
            Ok(ReceiptState::Conflicting)
        );
        assert_eq!(compare("different", &bytes, 1, &vals), Err(Error::Scope));
        assert_eq!(compare(&key, &bytes, 0, &vals), Err(Error::Schema));
        assert_eq!(compare(&key, &bytes, 1, &vals[..1]), Err(Error::Schema));
        let malformed = [Scalar::Text(key.clone()), Scalar::Bytes(vec![0])];
        assert_eq!(compare(&key, &bytes, 1, &malformed), Err(Error::Schema));
    }
}
