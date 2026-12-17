//! Byte-exact application intent signature. Proof of possession is not
//! Arcum Auth permission, current placement, workflow readiness or dispatch.
use horizon_core::advisory::RecordedIntent;
use horizon_store::{intent::intent_digest, nonce::fenced::PolicyStamp};
use ring::signature::{UnparsedPublicKey, ED25519};

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Shape,
    Identity,
}

pub fn signing_payload(record: &RecordedIntent, stamp: PolicyStamp) -> Result<[u8; 80], Error> {
    if stamp.fingerprint == [0; 32] || stamp.revision.get() > i64::MAX as u64 {
        return Err(Error::Shape);
    }
    let digest = intent_digest(record).map_err(|_| Error::Shape)?;
    let mut bytes = [0; 80];
    bytes[..8].copy_from_slice(b"HZINTSIG");
    bytes[8..16].copy_from_slice(&stamp.revision.get().to_be_bytes());
    bytes[16..48].copy_from_slice(&stamp.fingerprint);
    bytes[48..].copy_from_slice(&digest);
    Ok(bytes)
}

/// The expected key must come from a separately verified identity source,
/// never from the submitted record. The stamp is the current trusted stamp.
pub fn verify(
    record: &RecordedIntent,
    stamp: PolicyStamp,
    expected_key: &[u8; 32],
    signature: &[u8],
) -> Result<(), Error> {
    if expected_key == &[0; 32] || expected_key != &record.app_key {
        return Err(Error::Identity);
    }
    UnparsedPublicKey::new(&ED25519, expected_key)
        .verify(&signing_payload(record, stamp)?, signature)
        .map_err(|_| Error::Identity)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use horizon_core::{
        advisory::{IntentBinding, OperationName, OperationScope, WorkerClass},
        catalogue::{AppKey, Name, ServiceKey, ZoneKey},
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::num::NonZeroU64;

    pub(crate) fn fixture(app_key: [u8; 32]) -> RecordedIntent {
        let name = |a| Name::parse(a).unwrap();
        let zone = ZoneKey {
            tenant: name("tenant"),
            zone: name("one"),
        };
        RecordedIntent {
            binding: IntentBinding {
                scope: OperationScope {
                    service: ServiceKey {
                        app: AppKey {
                            zone: zone.clone(),
                            app: name("shop"),
                            deployment: name("primary"),
                        },
                        service: name("orders"),
                    },
                    destination: zone,
                    operation: OperationName::parse("GET /orders").unwrap(),
                    worker_class: WorkerClass::Passenger,
                },
                intent_nonce: [1; 16],
                payload_sha256: [2; 32],
                catalogue_revision: 1,
                grant_revision: 2,
                workflow_revision: 3,
                worker: name("worker"),
            },
            app_key,
            created_at_seconds: 100,
            payload_bytes: 10,
            eligible: true,
        }
    }

    #[test]
    fn application_signature_cannot_be_retargeted_to_another_intent_or_policy() {
        let app = Ed25519KeyPair::from_seed_unchecked(&[6; 32]).unwrap();
        let key = app.public_key().as_ref().try_into().unwrap();
        let mut record = fixture(key);
        let stamp = PolicyStamp {
            revision: NonZeroU64::MIN,
            fingerprint: [7; 32],
        };
        let signed = app.sign(&signing_payload(&record, stamp).unwrap());
        assert_eq!(verify(&record, stamp, &key, signed.as_ref()), Ok(()));
        assert!(verify(&record, stamp, &[8; 32], signed.as_ref()).is_err());
        let newer = PolicyStamp {
            fingerprint: [8; 32],
            ..stamp
        };
        assert!(verify(&record, newer, &key, signed.as_ref()).is_err());
        record.binding.scope.service.app.deployment = Name::parse("secondary").unwrap();
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.binding.grant_revision += 1;
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.eligible = false;
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.binding.intent_nonce = [3; 16];
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.binding.payload_sha256 = [4; 32];
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.binding.scope.destination.zone = Name::parse("other-zone").unwrap();
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.binding.worker = Name::parse("other-worker").unwrap();
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.created_at_seconds += 1;
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
        record = fixture(key);
        record.payload_bytes += 1;
        assert!(verify(&record, stamp, &key, signed.as_ref()).is_err());
    }
}
