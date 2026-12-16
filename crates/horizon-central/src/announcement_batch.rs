//! Signed explicit deltas with a deployment-scoped revision fence.
use super::{
    field, Announcement, AppKey, Error, Name, PublisherBinding, Withdrawal, CLOCK_SKEW, MAX_AGE,
};
use horizon_store::publication::{AppRevision, MAX_FENCED_PUBLICATIONS};
use ring::{
    digest::{digest, Digest, SHA256},
    signature::{UnparsedPublicKey, ED25519},
};
use std::collections::BTreeMap;

const DOMAIN: &[u8; 8] = b"HZBDL001";
const MIXED_DOMAIN: &[u8; 8] = b"HZMIX001";
const WITHDRAW_DOMAIN: &[u8; 8] = b"HZBWD001";

pub struct BatchEnvelope<'a> {
    pub app: &'a AppKey,
    pub revision: i64,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl BatchEnvelope<'_> {
    /// Bind the exact set of individually signed changes, independent of
    /// transport order. An omitted name is neither revoked nor withdrawn.
    pub fn signing_bytes(
        &self,
        principal: &Name,
        announcements: &[&Announcement<'_>],
    ) -> Result<Vec<u8>, Error> {
        let members = announcements.iter().map(|item| {
            (
                &item.key.app,
                &item.key.service,
                item.signing_bytes(principal),
            )
        });
        self.signing_members(principal, DOMAIN, announcements.len(), members)
    }

    /// A withdrawal batch is a separate authorization and signature domain.
    /// Names omitted from this explicit set are not withdrawn.
    pub fn signing_withdrawals(
        &self,
        principal: &Name,
        withdrawals: &[&Withdrawal<'_>],
    ) -> Result<Vec<u8>, Error> {
        let members = withdrawals.iter().map(|item| {
            (
                &item.key.app,
                &item.key.service,
                item.signing_bytes(principal),
            )
        });
        self.signing_members(principal, WITHDRAW_DOMAIN, withdrawals.len(), members)
    }

    /// Both explicit action sets must be present. Item signing domains bind
    /// the kind under a distinct envelope domain; any name may occur once.
    pub fn signing_mixed(
        &self,
        principal: &Name,
        announcements: &[&Announcement<'_>],
        withdrawals: &[&Withdrawal<'_>],
    ) -> Result<Vec<u8>, Error> {
        if announcements.is_empty() || withdrawals.is_empty() {
            return Err(Error::Denied);
        }
        let publishes = announcements.iter().map(|item| {
            (
                &item.key.app,
                &item.key.service,
                item.signing_bytes(principal),
            )
        });
        let removes = withdrawals.iter().map(|item| {
            (
                &item.key.app,
                &item.key.service,
                item.signing_bytes(principal),
            )
        });
        self.signing_members(
            principal,
            MIXED_DOMAIN,
            announcements.len().saturating_add(withdrawals.len()),
            publishes.chain(removes),
        )
    }

    fn signing_members<'a>(
        &self,
        principal: &Name,
        domain: &[u8; 8],
        len: usize,
        items: impl Iterator<Item = (&'a AppKey, &'a Name, Result<Vec<u8>, Error>)>,
    ) -> Result<Vec<u8>, Error> {
        if self.revision < 1
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|d| (1..=MAX_AGE).contains(&d))
            || !(1..=MAX_FENCED_PUBLICATIONS).contains(&len)
        {
            return Err(Error::Denied);
        }
        let mut members: BTreeMap<&Name, Digest> = BTreeMap::new();
        for (app, name, signed) in items {
            if app != self.app || members.insert(name, digest(&SHA256, &signed?)).is_some() {
                return Err(Error::Denied);
            }
        }
        let mut bytes = Vec::from(*domain);
        for name in [
            &self.app.zone.tenant,
            &self.app.zone.zone,
            &self.app.app,
            &self.app.deployment,
            principal,
        ] {
            field(&mut bytes, name.as_str())?;
        }
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes.push(members.len() as u8);
        for (member, digest) in members {
            field(&mut bytes, member.as_str())?;
            bytes.extend_from_slice(digest.as_ref());
        }
        Ok(bytes)
    }

    pub(super) fn live_at(&self, now: u64) -> bool {
        now >= self.issued_at.saturating_sub(CLOCK_SKEW) && now < self.expires_at
    }

    pub(super) fn verify(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
        announcements: &[&Announcement<'_>],
    ) -> Result<AppRevision<'_>, Error> {
        self.verify_payload(tenant, publisher, signature, || {
            self.signing_bytes(&publisher.principal, announcements)
        })
    }

    pub(super) fn verify_withdrawals(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
        withdrawals: &[&Withdrawal<'_>],
    ) -> Result<AppRevision<'_>, Error> {
        self.verify_payload(tenant, publisher, signature, || {
            self.signing_withdrawals(&publisher.principal, withdrawals)
        })
    }

    pub(super) fn verify_mixed(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
        announcements: &[&Announcement<'_>],
        withdrawals: &[&Withdrawal<'_>],
    ) -> Result<AppRevision<'_>, Error> {
        self.verify_payload(tenant, publisher, signature, || {
            self.signing_mixed(&publisher.principal, announcements, withdrawals)
        })
    }

    fn verify_payload(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
        payload: impl FnOnce() -> Result<Vec<u8>, Error>,
    ) -> Result<AppRevision<'_>, Error> {
        if &self.app.zone.tenant != tenant
            || self.app != &publisher.app
            || publisher.signing_key == [0; 32]
        {
            return Err(Error::Denied);
        }
        let bytes = payload()?;
        UnparsedPublicKey::new(&ED25519, publisher.signing_key)
            .verify(&bytes, signature)
            .map_err(|_| Error::Denied)?;
        Ok(AppRevision {
            app: self.app,
            revision: self.revision,
            digest: digest(&SHA256, &bytes)
                .as_ref()
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{
        advisory::OperationName,
        catalogue::{Protocol, ServiceKey, ZoneKey},
    };
    use horizon_store::Manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn envelope_binds_revision_and_exact_member_set_independent_of_order() {
        let n = |value| Name::parse(value).unwrap();
        let app = AppKey {
            zone: ZoneKey {
                tenant: n("owner"),
                zone: n("eu"),
            },
            app: n("shop"),
            deployment: n("one"),
        };
        let key = ServiceKey {
            app: app.clone(),
            service: n("first"),
        };
        let second = ServiceKey {
            app: app.clone(),
            service: n("second"),
        };
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: [OperationName::parse("GET /").unwrap()].into(),
            max_payload_bytes: 64,
        };
        let a = Announcement {
            key: &key,
            manifest: &manifest,
            revision: 1,
            issued_at: 100,
            expires_at: 145,
            nonce: [1; 16],
        };
        let b = Announcement {
            key: &second,
            nonce: [2; 16],
            ..a
        };
        let envelope = BatchEnvelope {
            app: &app,
            revision: 3,
            issued_at: 100,
            expires_at: 145,
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let publisher = PublisherBinding {
            app: app.clone(),
            principal: n("publisher"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let signed = sign.sign(
            &envelope
                .signing_bytes(&publisher.principal, &[&a, &b])
                .unwrap(),
        );
        let signature = signed.as_ref().try_into().unwrap();
        assert!(envelope
            .verify(&n("owner"), &publisher, signature, &[&b, &a])
            .is_ok());
        assert!(envelope
            .verify(&n("owner"), &publisher, signature, &[&a])
            .is_err());
        assert!(envelope
            .verify(&n("owner"), &publisher, signature, &[&a, &a])
            .is_err());
        assert!(envelope
            .verify(&n("foreign"), &publisher, signature, &[&a, &b])
            .is_err());
        let new = BatchEnvelope {
            revision: 4,
            ..envelope
        };
        assert!(new
            .verify(&n("owner"), &publisher, signature, &[&a, &b])
            .is_err());
        let modified = Announcement { revision: 2, ..b };
        assert!(envelope
            .verify(&n("owner"), &publisher, signature, &[&a, &modified])
            .is_err());
        let mut foreign = second.clone();
        foreign.app.deployment = n("other");
        let foreign = Announcement { key: &foreign, ..b };
        assert!(envelope
            .signing_bytes(&publisher.principal, &[&a, &foreign])
            .is_err());
        assert!(envelope.live_at(95));
        assert!(!envelope.live_at(94));
        assert!(!envelope.live_at(145));
    }
}
