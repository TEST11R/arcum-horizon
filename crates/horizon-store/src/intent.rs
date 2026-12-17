//! Insert-only original service intents for the regional advisory kernel.
//! This store does not authenticate authors, consume a regional nonce, or
//! attest that current catalogue/grant/worker state still matches an intent.
use super::{
    guarded_lookup, mutation, open_private_table, read_error, read_ids, request_id, submit_while,
    Error,
};
use horizon_core::{
    advisory::{IntentBinding, OperationName, OperationScope, RecordedIntent, WorkerClass},
    catalogue::{AppKey, Name, ServiceKey, ZoneKey},
};
use libssdb::client::{decode_scalars, Operation, Outcome, Scalar, ScalarRef, Session};
use sha2::{Digest, Sha256};
use std::{fmt::Write, num::NonZeroU64, path::Path};

pub const TABLE: &str = "horizon-intents";
pub const SCHEMA: [&str; 14] = [
    "!text", "text", "text", "text", "integer", "text", "bytes", "integer", "integer", "integer",
    "bytes", "integer", "integer", "boolean",
];
const COLUMNS: [u8; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];

pub struct Intents {
    tenant: Name,
    session: Session,
}

/// Read-only convergence evidence. Absence does not prove an in-flight
/// insert could not commit, and no state authorizes resubmission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentObservation {
    NotObserved,
    Exact,
    Conflicting,
}

impl Intents {
    /// Open an operator-provisioned private enrollment for this tenant.
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        let session = open_private_table(endpoint, TABLE, SCHEMA.len())?;
        Ok(Self { tenant, session })
    }

    /// Socket of the bound private session, never its signing seed.
    pub fn socket_path(&self) -> &Path {
        &self.session.endpoint().socket
    }

    /// Check the native enrollment's tenant before sending Auth proofs or
    /// starting native I/O. This validates encoded identity, not authority.
    pub fn check_record_scope(&self, record: &RecordedIntent) -> Result<(), Error> {
        let b = &record.binding;
        let index = key(&self.tenant, &b.scope.service.app, b.intent_nonce)?;
        if self.tenant != b.scope.destination.tenant {
            return Err(Error::Scope);
        }
        encode(&index, record)?;
        Ok(())
    }

    /// Reconcile an uncertain insert with fresh, disjoint read IDs and an
    /// independent trusted read authority. No native mutation takes place.
    pub fn reconcile_while(
        &self,
        submission_id: [u8; 16],
        read_ids_pair: [[u8; 16]; 2],
        expected: &RecordedIntent,
        can_read: &dyn Fn() -> bool,
    ) -> Result<IntentObservation, Error> {
        request_id(submission_id)?;
        read_ids(read_ids_pair[0], read_ids_pair[1])?;
        if read_ids_pair.contains(&submission_id) {
            return Err(Error::Rejected);
        }
        self.check_record_scope(expected)?;
        let observed = self.load_while(
            read_ids_pair[0],
            read_ids_pair[1],
            &expected.binding.scope.service.app,
            expected.binding.intent_nonce,
            can_read,
        )?;
        let result = compare_original_intent(expected, observed.as_ref());
        if !can_read() {
            return Err(Error::Rejected);
        }
        result
    }

    /// Write a previously authenticated app intent. The exact application
    /// namespace and intent nonce are immutable. No retry on ambiguous status.
    pub fn record(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        record: &RecordedIntent,
    ) -> Result<u64, Error> {
        self.record_while(id, row, record, &|| true)
    }

    /// Capture only an already authorized, authenticated application intent.
    /// Lost authority after an acknowledged insert requires read-only
    /// reconciliation using fresh IDs, never another insert.
    pub fn record_while(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        record: &RecordedIntent,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        let b = &record.binding;
        let index = key(&self.tenant, &b.scope.service.app, b.intent_nonce)?;
        if self.tenant != b.scope.destination.tenant {
            return Err(Error::Scope);
        }
        let fields = encode(&index, record)?;
        submit_while(allowed, || {
            mutation(self.session.submit(
                id,
                &Operation::Insert {
                    row: row.get(),
                    values: &fields,
                },
            ))
        })
    }

    /// Reads the original immutable record, not a fresh authorization. A
    /// missing or malformed row must never be replaced with caller defaults.
    pub fn load(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        app: &AppKey,
        nonce: [u8; 16],
    ) -> Result<Option<RecordedIntent>, Error> {
        self.load_while(locate_id, read_id, app, nonce, &|| true)
    }

    /// Preserve original native intent identity and recheck the same grant
    /// around both read-only I/O steps. Denial never reveals row existence.
    pub fn load_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        app: &AppKey,
        nonce: [u8; 16],
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<RecordedIntent>, Error> {
        read_ids(locate_id, read_id)?;
        let index = key(&self.tenant, app, nonce)?;
        guarded_lookup(
            allowed,
            || {
                self.session
                    .locate(locate_id, 0, ScalarRef::Text(&index))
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
                if version == 0 {
                    return Err(Error::UnexpectedReply);
                }
                decode(
                    app,
                    nonce,
                    &index,
                    &decode_scalars(&bytes).map_err(|_| Error::Schema)?,
                )
            },
        )
    }
}

fn compare_original_intent(
    expected: &RecordedIntent,
    actual: Option<&RecordedIntent>,
) -> Result<IntentObservation, Error> {
    let Some(actual) = actual else {
        return Ok(IntentObservation::NotObserved);
    };
    Ok(if intent_digest(expected)? == intent_digest(actual)? {
        IntentObservation::Exact
    } else {
        IntentObservation::Conflicting
    })
}

fn key(tenant: &Name, app: &AppKey, nonce: [u8; 16]) -> Result<String, Error> {
    if tenant != &app.zone.tenant {
        return Err(Error::Scope);
    }
    if nonce == [0; 16] {
        return Err(Error::InvalidManifest);
    }
    let mut key = format!(
        "{}|{}|{}|{}|",
        tenant.as_str(),
        app.zone.zone.as_str(),
        app.app.as_str(),
        app.deployment.as_str()
    );
    for byte in nonce {
        write!(&mut key, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(key)
}

fn encode<'a>(index: &'a str, record: &'a RecordedIntent) -> Result<[ScalarRef<'a>; 14], Error> {
    let b = &record.binding;
    let s = &b.scope;
    let rev = |v| {
        i64::try_from(v)
            .ok()
            .filter(|v| *v > 0)
            .ok_or(Error::InvalidManifest)
    };
    record.check_shape().map_err(|_| Error::InvalidManifest)?;
    Ok([
        ScalarRef::Text(index),
        ScalarRef::Text(s.service.service.as_str()),
        ScalarRef::Text(s.destination.zone.as_str()),
        ScalarRef::Text(s.operation.as_str()),
        ScalarRef::Integer(class_tag(s.worker_class)),
        ScalarRef::Text(b.worker.as_str()),
        ScalarRef::Bytes(&b.payload_sha256),
        ScalarRef::Integer(rev(b.catalogue_revision)?),
        ScalarRef::Integer(rev(b.grant_revision)?),
        ScalarRef::Integer(rev(b.workflow_revision)?),
        ScalarRef::Bytes(&record.app_key),
        ScalarRef::Integer(
            i64::try_from(record.created_at_seconds).map_err(|_| Error::InvalidManifest)?,
        ),
        ScalarRef::Integer(i64::from(record.payload_bytes)),
        ScalarRef::Boolean(record.eligible),
    ])
}

/// Commitment to the exact immutable native intent values, independent of
/// an operator-assigned storage row number and native operation ID.
pub fn intent_digest(record: &RecordedIntent) -> Result<[u8; 32], Error> {
    let app = &record.binding.scope.service.app;
    let index = key(&app.zone.tenant, app, record.binding.intent_nonce)?;
    let mut hash = Sha256::new();
    hash.update(b"HZINT001");
    for field in encode(&index, record)? {
        let (tag, bytes) = match field {
            ScalarRef::Text(text) => (1, text.as_bytes()),
            ScalarRef::Bytes(bytes) => (2, bytes),
            ScalarRef::Integer(value) => {
                hash.update([3]);
                hash.update(value.to_be_bytes());
                continue;
            }
            ScalarRef::Boolean(value) => {
                hash.update([4, u8::from(value)]);
                continue;
            }
            ScalarRef::Null => return Err(Error::InvalidManifest),
        };
        hash.update([tag]);
        hash.update(
            u32::try_from(bytes.len())
                .map_err(|_| Error::InvalidManifest)?
                .to_be_bytes(),
        );
        hash.update(bytes);
    }
    Ok(hash.finalize().into())
}

fn decode(
    app: &AppKey,
    nonce: [u8; 16],
    index: &str,
    fields: &[Scalar],
) -> Result<RecordedIntent, Error> {
    use Scalar::{Boolean, Bytes, Integer, Text};
    let [Text(found), Text(service), Text(zone), Text(operation), Integer(class), Text(worker), Bytes(digest), Integer(catalogue), Integer(grant), Integer(workflow), Bytes(app_key), Integer(created), Integer(size), Boolean(eligible)] =
        fields
    else {
        return Err(Error::Schema);
    };
    if found != index {
        return Err(Error::Scope);
    }
    let name = |v: &str| Name::parse(v).map_err(|_| Error::Schema);
    let rev = |v: i64| {
        u64::try_from(v)
            .ok()
            .filter(|v| *v > 0)
            .ok_or(Error::Schema)
    };
    let record = RecordedIntent {
        binding: IntentBinding {
            scope: OperationScope {
                service: ServiceKey {
                    app: app.clone(),
                    service: name(service)?,
                },
                destination: ZoneKey {
                    tenant: app.zone.tenant.clone(),
                    zone: name(zone)?,
                },
                operation: OperationName::parse(operation).ok_or(Error::Schema)?,
                worker_class: from_tag(*class)?,
            },
            intent_nonce: nonce,
            payload_sha256: digest.as_slice().try_into().map_err(|_| Error::Schema)?,
            catalogue_revision: rev(*catalogue)?,
            grant_revision: rev(*grant)?,
            workflow_revision: rev(*workflow)?,
            worker: name(worker)?,
        },
        app_key: app_key.as_slice().try_into().map_err(|_| Error::Schema)?,
        created_at_seconds: u64::try_from(*created).map_err(|_| Error::Schema)?,
        payload_bytes: u32::try_from(*size).map_err(|_| Error::Schema)?,
        eligible: *eligible,
    };
    record.check_shape().map_err(|_| Error::Schema)?;
    Ok(record)
}

fn class_tag(class: WorkerClass) -> i64 {
    match class {
        WorkerClass::Transport => 1,
        WorkerClass::Passenger => 2,
        WorkerClass::PassengerPlus => 3,
        WorkerClass::Shield => 4,
        WorkerClass::ActionMcp => 5,
        WorkerClass::Custom => 6,
    }
}

fn from_tag(tag: i64) -> Result<WorkerClass, Error> {
    match tag {
        1 => Ok(WorkerClass::Transport),
        2 => Ok(WorkerClass::Passenger),
        3 => Ok(WorkerClass::PassengerPlus),
        4 => Ok(WorkerClass::Shield),
        5 => Ok(WorkerClass::ActionMcp),
        6 => Ok(WorkerClass::Custom),
        _ => Err(Error::Schema),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    fn recorded() -> RecordedIntent {
        RecordedIntent {
            binding: IntentBinding {
                scope: OperationScope {
                    service: ServiceKey {
                        app: AppKey {
                            zone: ZoneKey {
                                tenant: n("a"),
                                zone: n("EU1"),
                            },
                            app: n("shop"),
                            deployment: n("one"),
                        },
                        service: n("items"),
                    },
                    destination: ZoneKey {
                        tenant: n("a"),
                        zone: n("EU2"),
                    },
                    operation: OperationName::parse("POST /items").unwrap(),
                    worker_class: WorkerClass::PassengerPlus,
                },
                intent_nonce: [0x0a; 16],
                payload_sha256: [0x0b; 32],
                catalogue_revision: 17,
                grant_revision: 23,
                workflow_revision: 31,
                worker: n("worker"),
            },
            app_key: [0x0c; 32],
            created_at_seconds: 14,
            payload_bytes: 16,
            eligible: false,
        }
    }

    fn owned(input: [ScalarRef<'_>; 14]) -> Vec<Scalar> {
        input
            .into_iter()
            .map(|item| match item {
                ScalarRef::Text(s) => Scalar::Text(s.into()),
                ScalarRef::Integer(n) => Scalar::Integer(n),
                ScalarRef::Bytes(b) => Scalar::Bytes(b.into()),
                ScalarRef::Boolean(b) => Scalar::Boolean(b),
                ScalarRef::Null => Scalar::Null,
            })
            .collect()
    }

    #[test]
    fn uncertain_intent_observation_never_confuses_absence_or_conflict_with_exact() {
        let expected = recorded();
        let mut after = recorded();
        assert_eq!(
            compare_original_intent(&expected, None),
            Ok(IntentObservation::NotObserved)
        );
        assert_eq!(
            compare_original_intent(&expected, Some(&after)),
            Ok(IntentObservation::Exact)
        );
        after.binding.workflow_revision += 1;
        assert_eq!(
            compare_original_intent(&expected, Some(&after)),
            Ok(IntentObservation::Conflicting)
        );
        after = recorded();
        after.eligible = !expected.eligible;
        assert_eq!(
            compare_original_intent(&expected, Some(&after)),
            Ok(IntentObservation::Conflicting)
        );
    }

    #[test]
    fn intent_lookup_loses_authority_without_disclosing_presence_or_errors() {
        let live = std::cell::Cell::new(true);
        for result in [Ok(None), Ok(Some(3)), Err(Error::Unavailable)] {
            live.set(true);
            assert_eq!(
                guarded_lookup::<()>(
                    &|| live.get(),
                    || {
                        live.set(false);
                        result
                    },
                    |_| panic!("read after denial")
                ),
                Err(Error::Rejected),
            );
        }
        live.set(true);
        assert_eq!(
            guarded_lookup::<()>(
                &|| live.get(),
                || Ok(Some(3)),
                |_| {
                    live.set(false);
                    Err(Error::Unavailable)
                }
            ),
            Err(Error::Rejected),
        );
    }

    #[test]
    fn immutable_identity_is_exact_application_and_intent_nonce() {
        let r = recorded();
        let mut app = r.binding.scope.service.app;
        let id = key(&n("a"), &app, r.binding.intent_nonce).unwrap();
        assert_eq!(id, format!("a|EU1|shop|one|{}", "0a".repeat(16)));
        assert_eq!(
            key(&n("b"), &app, r.binding.intent_nonce),
            Err(Error::Scope)
        );
        app.deployment = n("two");
        assert_ne!(key(&n("a"), &app, r.binding.intent_nonce).unwrap(), id);
        assert_eq!(key(&n("a"), &app, [0; 16]), Err(Error::InvalidManifest));
        assert_ne!(key(&n("a"), &app, [1; 16]).unwrap(), id);
    }

    #[test]
    fn round_trip_preserves_every_binding_and_never_upgrades_ineligible() {
        let r = recorded();
        let b = &r.binding;
        let app = &b.scope.service.app;
        let k = key(&n("a"), app, b.intent_nonce).unwrap();
        let v = owned(encode(&k, &r).unwrap());
        let actual = decode(app, b.intent_nonce, &k, &v).unwrap();
        assert_eq!(&actual.binding, b);
        assert_eq!(actual.app_key, r.app_key);
        assert_eq!(actual.created_at_seconds, r.created_at_seconds);
        assert_eq!(actual.payload_bytes, r.payload_bytes);
        assert!(!actual.eligible);
    }

    #[test]
    fn decoded_record_never_substitutes_for_current_regional_authority() {
        use horizon_core::{
            advisory::{
                evaluate, CurrentGrant, CurrentService, CurrentWorker, Denial, RegionalSnapshot,
            },
            catalogue::Protocol,
        };
        use std::collections::BTreeSet;

        let mut original = recorded();
        original.eligible = true;
        let b = &original.binding;
        let app = &b.scope.service.app;
        let index = key(&n("a"), app, b.intent_nonce).unwrap();
        let values = owned(encode(&index, &original).unwrap());
        let stored = decode(app, b.intent_nonce, &index, &values).unwrap();
        let ops = BTreeSet::from([b.scope.operation.clone()]);
        let regional_key = [0xad; 32];
        let current = || RegionalSnapshot {
            current_app_key: Some(original.app_key),
            destination: &b.scope.destination,
            current_region_key: Some(regional_key),
            intent: Some(&stored),
            service: Some(CurrentService {
                key: &b.scope.service,
                operations: &ops,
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
                workflow_revision: b.workflow_revision,
                worker: &b.worker,
                ready: true,
            }),
        };
        assert!(evaluate(b, regional_key, current(), 58).is_ok());
        assert_eq!(
            evaluate(b, regional_key, current(), 59),
            Err(Denial::IntentTime)
        );
        let mut revoked = current();
        revoked.grant.as_mut().unwrap().active = false;
        assert_eq!(
            evaluate(b, regional_key, revoked, 58),
            Err(Denial::GrantChanged)
        );
        let mut rotated = current();
        rotated.current_app_key = Some([0xbc; 32]);
        assert_eq!(
            evaluate(b, regional_key, rotated, 58),
            Err(Denial::IntentBinding)
        );
    }

    #[test]
    fn legacy_partial_rows_and_corrupt_values_fail_closed() {
        let mut r = recorded();
        let b = &r.binding;
        let app = &b.scope.service.app;
        let k = key(&n("a"), app, b.intent_nonce).unwrap();
        let v = owned(encode(&k, &r).unwrap());
        for (column, bad) in [
            (1, Scalar::Null),
            (3, Scalar::Text(" /items".into())),
            (4, Scalar::Integer(7)),
            (6, Scalar::Bytes(vec![4; 31])),
            (6, Scalar::Bytes(vec![0; 32])),
            (9, Scalar::Integer(0)),
            (10, Scalar::Bytes(vec![4; 33])),
            (10, Scalar::Bytes(vec![0; 32])),
            (11, Scalar::Integer(-1)),
            (11, Scalar::Integer(0)),
            (12, Scalar::Integer(65537)),
            (13, Scalar::Null),
        ] {
            let mut v = v.clone();
            v[column] = bad;
            assert!(matches!(
                decode(app, b.intent_nonce, &k, &v),
                Err(Error::Schema)
            ));
        }
        assert!(matches!(
            decode(app, b.intent_nonce, "other-index", &v),
            Err(Error::Scope)
        ));
        assert!(matches!(decode(app, [0; 16], &k, &v), Err(Error::Schema)));
        r.binding.workflow_revision = i64::MAX as u64 + 1;
        assert_eq!(encode(&k, &r), Err(Error::InvalidManifest));
    }
}
