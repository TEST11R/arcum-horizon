//! Explicit, signed service tombstones. Omission from a delta is inert.
use super::{field, Error, Name, Publication, PublisherBinding, ServiceKey, CLOCK_SKEW, MAX_AGE};
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ED25519},
};

const WITHDRAW_DOMAIN: &[u8; 8] = b"HZWDW001";

pub struct Withdrawal<'a> {
    pub key: &'a ServiceKey,
    /// Must advance one currently active revision. Revision one is creation.
    pub revision: i64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: [u8; 16],
}

impl Withdrawal<'_> {
    pub fn signing_bytes(&self, principal: &Name) -> Result<Vec<u8>, Error> {
        if self.revision < 2
            || self.nonce == [0; 16]
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|d| (1..=MAX_AGE).contains(&d))
        {
            return Err(Error::Denied);
        }
        let mut bytes = Vec::from(*WITHDRAW_DOMAIN);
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
        Ok(bytes)
    }

    pub(super) fn live_at(&self, now: u64) -> bool {
        now >= self.issued_at.saturating_sub(CLOCK_SKEW) && now < self.expires_at
    }

    pub(super) fn verify_signed(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
    ) -> Result<Publication<'_>, Error> {
        if &self.key.app.zone.tenant != tenant
            || self.key.app != publisher.app
            || publisher.signing_key == [0; 32]
        {
            return Err(Error::Denied);
        }
        let bytes = self.signing_bytes(&publisher.principal)?;
        UnparsedPublicKey::new(&ED25519, publisher.signing_key)
            .verify(&bytes, signature)
            .map_err(|_| Error::Denied)?;
        Ok(Publication {
            service: self.key,
            revision: self.revision,
            nonce: self.nonce,
            digest: digest(&SHA256, &bytes)
                .as_ref()
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::Announcement;
    use super::*;
    use horizon_core::{
        advisory::OperationName,
        catalogue::{AppKey, Protocol, ZoneKey},
    };
    use horizon_store::Manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn withdrawal_cannot_be_created_retargeted_or_signed_as_publication() {
        let n = |s| Name::parse(s).unwrap();
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("eu"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("items"),
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
        let publisher = PublisherBinding {
            app: key.app.clone(),
            principal: n("app"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let message = Withdrawal {
            key: &key,
            revision: 2,
            issued_at: 100,
            expires_at: 145,
            nonce: [1; 16],
        };
        let bytes = message.signing_bytes(&publisher.principal).unwrap();
        let signature = sign.sign(&bytes);
        let signature = signature.as_ref().try_into().unwrap();
        assert_eq!(
            message
                .verify_signed(&n("owner"), &publisher, signature)
                .unwrap()
                .revision,
            2
        );
        assert!(message.live_at(95));
        assert!(!message.live_at(94));
        assert!(!message.live_at(145));
        assert!(message
            .verify_signed(&n("foreign"), &publisher, signature)
            .is_err());
        let changed = ServiceKey {
            service: n("notes"),
            ..key.clone()
        };
        for changed in [
            Withdrawal {
                key: &changed,
                ..message
            },
            Withdrawal {
                revision: 3,
                ..message
            },
            Withdrawal {
                revision: 1,
                ..message
            },
            Withdrawal {
                nonce: [2; 16],
                ..message
            },
        ] {
            assert!(changed
                .verify_signed(&n("owner"), &publisher, signature)
                .is_err());
        }
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: [OperationName::parse("GET /items").unwrap()].into(),
            max_payload_bytes: 64,
        };
        let announcement = Announcement {
            key: message.key,
            manifest: &manifest,
            revision: message.revision,
            issued_at: message.issued_at,
            expires_at: message.expires_at,
            nonce: message.nonce,
        };
        let wrong = sign.sign(&announcement.signing_bytes(&publisher.principal).unwrap());
        assert!(message
            .verify_signed(&n("owner"), &publisher, wrong.as_ref().try_into().unwrap())
            .is_err());
    }
}
