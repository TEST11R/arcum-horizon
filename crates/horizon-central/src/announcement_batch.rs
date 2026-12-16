//! Signed explicit deltas with a deployment-scoped revision fence.
use super::{field, Announcement, AppKey, Error, Name, PublisherBinding, CLOCK_SKEW, MAX_AGE};
use horizon_store::publication::{AppRevision, MAX_FENCED_PUBLICATIONS};
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ED25519},
};
use std::collections::BTreeMap;

const DOMAIN: &[u8; 8] = b"HZBDL001";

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
        if self.revision < 1
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|d| (1..=MAX_AGE).contains(&d))
            || !(1..=MAX_FENCED_PUBLICATIONS).contains(&announcements.len())
        {
            return Err(Error::Denied);
        }
        let mut members = BTreeMap::new();
        for item in announcements {
            if &item.key.app != self.app
                || members
                    .insert(
                        &item.key.service,
                        digest(&SHA256, &item.signing_bytes(principal)?),
                    )
                    .is_some()
            {
                return Err(Error::Denied);
            }
        }
        let mut bytes = Vec::from(*DOMAIN);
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
        if &self.app.zone.tenant != tenant
            || self.app != &publisher.app
            || publisher.signing_key == [0; 32]
        {
            return Err(Error::Denied);
        }
        let bytes = self.signing_bytes(&publisher.principal, announcements)?;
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
