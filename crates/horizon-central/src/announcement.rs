//! Authenticated, metadata-only publication into the existing native catalogue.
//! This is not a listener, ANP frame, route ticket or execution grant.
use crate::{auth_error, fresh_ids, Catalogue, ReadError};
use horizon_auth::Proofs;
use horizon_core::catalogue::{AppKey, Name, Protocol, ServiceKey};
use horizon_store::Manifest;
use ring::signature::{UnparsedPublicKey, ED25519};
use std::{
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};

const DOMAIN: &[u8; 8] = b"HZPUB001";
const MAX_AGE: u64 = 45;
const CLOCK_SKEW: u64 = 5;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Unavailable,
    RevisionConflict,
    MutationUnknown,
}

/// Supplied only from Central's trusted app enrolment configuration.
pub struct PublisherBinding {
    pub app: AppKey,
    pub principal: Name,
    pub signing_key: [u8; 32],
}

pub struct Announcement<'a> {
    pub key: &'a ServiceKey,
    pub manifest: &'a Manifest,
    pub revision: i64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: [u8; 16],
}

/// The native engine acknowledged one metadata mutation. This is neither a
/// read-back proof nor an authorization to take any other action.
#[derive(Debug, Eq, PartialEq)]
pub struct Committed {
    pub revision: i64,
    pub generation: u64,
}

impl Announcement<'_> {
    /// Deterministic bytes for a detached local publication signature. This
    /// is a typed artifact, not the historical JSON transport or a listener.
    pub fn signing_bytes(&self, principal: &Name) -> Result<Vec<u8>, Error> {
        if self.revision < 1
            || self.nonce == [0; 16]
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|d| (1..=MAX_AGE).contains(&d))
            || !(64..=65_536).contains(&self.manifest.max_payload_bytes)
            || !(1..=16).contains(&self.manifest.operations.len())
        {
            return Err(Error::Denied);
        }
        let mut bytes = Vec::from(*DOMAIN);
        let app = &self.key.app;
        for name in [
            &app.zone.tenant,
            &app.zone.zone,
            &app.app,
            &app.deployment,
            &self.key.service,
            principal,
        ] {
            field(&mut bytes, name.as_str())?;
        }
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes.push(match self.manifest.protocol {
            Protocol::Http => 1,
            Protocol::Mcp => 2,
            Protocol::Custom => 3,
        });
        bytes.extend_from_slice(&self.manifest.max_payload_bytes.to_be_bytes());
        bytes.push(self.manifest.operations.len() as u8);
        for operation in &self.manifest.operations {
            field(&mut bytes, operation.as_str())?;
        }
        Ok(bytes)
    }

    fn live_at(&self, now: u64) -> bool {
        now >= self.issued_at.saturating_sub(CLOCK_SKEW) && now < self.expires_at
    }

    fn verify(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
        now: u64,
    ) -> Result<(), Error> {
        if &self.key.app.zone.tenant != tenant
            || self.key.app != publisher.app
            || publisher.signing_key == [0; 32]
            || !self.live_at(now)
        {
            return Err(Error::Denied);
        }
        UnparsedPublicKey::new(&ED25519, publisher.signing_key)
            .verify(&self.signing_bytes(&publisher.principal)?, signature)
            .map_err(|_| Error::Denied)
    }
}

impl Catalogue {
    /// A create row is an operator-reserved id, never a caller-selected row.
    /// Native insert uniqueness and the revision CAS fence exact old requests.
    /// A lost response is surfaced, never retried or treated as a rejection.
    pub fn publish_metadata(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        announcement: &Announcement<'_>,
        signature: &[u8; 64],
        create_row: Option<NonZeroU64>,
    ) -> Result<Committed, Error> {
        announcement.verify(&self.tenant, publisher, signature, now()?)?;
        if (announcement.revision == 1) != create_row.is_some() {
            return Err(Error::RevisionConflict);
        }
        let decision = self
            .auth
            .catalogue_publish(token, &publisher.principal, announcement.key, proofs)
            .map_err(|denial| match auth_error(denial) {
                ReadError::Denied => Error::Denied,
                ReadError::Unavailable => Error::Unavailable,
            })?;
        let current = || Ok(decision.is_unexpired() && announcement.live_at(now()?));
        require_live(current)?;
        let [locate, read] = fresh_ids().map_err(|_| Error::Unavailable)?;
        let [submit, _] = fresh_ids().map_err(|_| Error::Unavailable)?;
        if submit == locate || submit == read {
            return Err(Error::Unavailable);
        }
        let current_row = if create_row.is_none() {
            let row = self
                .store
                .read(locate, read, announcement.key)
                .map_err(storage_error)?;
            let row = row
                .filter(|stored| {
                    stored.active() && is_next(stored.revision(), announcement.revision)
                })
                .ok_or(Error::RevisionConflict)?;
            Some(row)
        } else {
            None
        };
        require_live(current)?;
        let generation = match (create_row, current_row) {
            (Some(row), None) => {
                self.store
                    .register(submit, row, announcement.key, announcement.manifest)
            }
            (None, Some(row)) => self.store.revise(submit, &row, announcement.manifest),
            _ => return Err(Error::RevisionConflict),
        }
        .map_err(storage_error)?;
        Ok(Committed {
            revision: announcement.revision,
            generation,
        })
    }
}

fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Unavailable)
}

fn field(bytes: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    bytes.push(u8::try_from(value.len()).map_err(|_| Error::Denied)?);
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

fn require_live(current: impl FnOnce() -> Result<bool, Error>) -> Result<(), Error> {
    if current()? {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}

fn is_next(current: i64, proposed: i64) -> bool {
    current >= 1 && current.checked_add(1) == Some(proposed)
}

fn storage_error(error: horizon_store::Error) -> Error {
    use horizon_store::Error as Native;
    match error {
        Native::Scope | Native::InvalidManifest => Error::Denied,
        Native::Rejected | Native::Withdrawn => Error::RevisionConflict,
        Native::MutationUnknown => Error::MutationUnknown,
        _ => Error::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{advisory::OperationName, catalogue::ZoneKey};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::BTreeSet;

    #[test]
    fn signature_binds_exact_scope_version_window_and_metadata() {
        let n = |s| Name::parse(s).unwrap();
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("EU1"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("items"),
        };
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /items").unwrap()]),
            max_payload_bytes: 64,
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
        let mut publisher = PublisherBinding {
            app: key.app.clone(),
            principal: n("app-1"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let signed = Announcement {
            key: &key,
            manifest: &manifest,
            revision: 3,
            issued_at: 100,
            expires_at: 145,
            nonce: [1; 16],
        };
        let signature = sign.sign(&signed.signing_bytes(&publisher.principal).unwrap());
        let sig = signature.as_ref().try_into().unwrap();
        assert!(signed.verify(&n("owner"), &publisher, sig, 95).is_ok());
        for now in [94, 145] {
            assert_eq!(
                signed.verify(&n("owner"), &publisher, sig, now),
                Err(Error::Denied)
            );
        }
        assert_eq!(
            signed.verify(&n("foreign"), &publisher, sig, 100),
            Err(Error::Denied)
        );
        let mut other_manifest = manifest.clone();
        other_manifest.max_payload_bytes = 65;
        for modified in [
            Announcement {
                revision: 4,
                ..signed
            },
            Announcement {
                nonce: [2; 16],
                ..signed
            },
            Announcement {
                manifest: &other_manifest,
                ..signed
            },
            Announcement {
                expires_at: 146,
                ..signed
            },
        ] {
            assert_eq!(
                modified.verify(&n("owner"), &publisher, sig, 100),
                Err(Error::Denied)
            );
        }
        publisher.principal = n("app-2");
        assert_eq!(
            signed.verify(&n("owner"), &publisher, sig, 100),
            Err(Error::Denied)
        );
        publisher.app.deployment = n("different");
        assert_eq!(
            signed.verify(&n("owner"), &publisher, sig, 100),
            Err(Error::Denied)
        );
    }

    #[test]
    fn revision_fence_and_unknown_result_do_not_invite_retries() {
        assert!(is_next(2, 3));
        for (current, requested) in [(2, 2), (2, 4), (0, 1), (i64::MAX, i64::MIN)] {
            assert!(!is_next(current, requested));
        }
        assert_eq!(require_live(|| Ok(false)), Err(Error::Denied));
        assert_eq!(
            storage_error(horizon_store::Error::MutationUnknown),
            Error::MutationUnknown
        );
        assert_eq!(
            storage_error(horizon_store::Error::Rejected),
            Error::RevisionConflict
        );
    }
}
