//! An operator-composed application intent writer. No listener, automatic
//! submission, retry, or permission to dispatch the underlying operation.
use crate::{
    intent_signature,
    regional_advisory::read_window,
    zone_catalogue::NativeId,
    zone_policy::{two_phase_guard, IntentCheckError, PlacementFence, VerifiedZonePolicy},
};
use horizon_auth::{Client, Denial, Proofs};
use horizon_core::advisory::RecordedIntent;
use horizon_store::{intent::Intents, nonce::fenced::Fence, zone::Registry, Error as StoreError};
use sha2::{Digest, Sha256};
use std::num::NonZeroU64;

pub struct IntentWriter<'a> {
    auth: &'a Client,
    intents: &'a Intents,
    registry: &'a Registry,
    fence: &'a Fence,
    producer: [u8; 32],
}

pub struct Attempt<'a> {
    pub request: NativeId,
    pub row: NonZeroU64,
    pub policy_read_ids: [[NativeId; 2]; 2],
    pub placement: PlacementFence<'a>,
}

pub struct Authorization<'a> {
    pub token: &'a str,
    pub proofs: Proofs<'a>,
    pub signature: &'a [u8],
    pub clock: &'a dyn Fn() -> Option<u64>,
    /// A trusted live authority check. An unexpired snapshot or an old
    /// successful Auth decision is not proof that issuer and sources remain current.
    pub still_authoritative: &'a dyn Fn() -> bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Inactive,
    Intent(IntentCheckError),
    Auth(Denial),
    Store(StoreError),
}

impl<'a> IntentWriter<'a> {
    pub fn new(
        auth: &'a Client,
        intents: &'a Intents,
        registry: &'a Registry,
        fence: &'a Fence,
        producer: [u8; 32],
    ) -> Self {
        Self {
            auth,
            intents,
            registry,
            fence,
            producer,
        }
    }

    pub fn record(
        &self,
        policy: &VerifiedZonePolicy,
        intent: &RecordedIntent,
        authorization: Authorization<'_>,
        attempt: Attempt<'_>,
    ) -> Result<u64, Error> {
        self.registry
            .check_active_origin(attempt.placement.evidence)
            .map_err(Error::Store)?;
        if !policy.matches_placement(attempt.placement.evidence) {
            return Err(Error::Inactive);
        }
        attempt
            .placement
            .validate_ids(
                std::iter::once(attempt.request)
                    .chain(attempt.policy_read_ids.into_iter().flatten()),
            )
            .map_err(Error::Store)?;
        self.intents
            .check_record_scope(intent)
            .map_err(Error::Store)?;
        let start = (authorization.clock)().ok_or(Error::Inactive)?;
        let expires = intent.expires_before().map_err(|_| Error::Inactive)?;
        let clock =
            || (authorization.clock)().filter(|&now| now < expires && policy.is_current_at(now));
        let authoritative = read_window(start, &clock, authorization.still_authoritative);
        if !authoritative() {
            return Err(Error::Inactive);
        }
        policy
            .check_signed_intent(&self.producer, intent, authorization.signature, start)
            .map_err(Error::Intent)?;
        let app = &intent.binding.scope.service.app;
        let principal = policy.application_subject(app).ok_or(Error::Inactive)?;
        let digest = authorization_digest(intent, policy.stamp())
            .map_err(|e| Error::Intent(IntentCheckError::Signature(e)))?;
        let grant = self
            .auth
            .application_intent_record(
                authorization.token,
                principal,
                &app.zone.tenant,
                digest,
                authorization.proofs,
            )
            .map_err(Error::Auth)?;
        let allowed = || grant.is_unexpired() && authoritative();
        let guarded = two_phase_guard(&allowed, |phase| {
            attempt.placement.confirm(self.registry, phase, &allowed)
                && self
                    .fence
                    .confirm_stamp_while(
                        attempt.policy_read_ids[phase],
                        policy.destination(),
                        policy.stamp(),
                        &allowed,
                    )
                    .is_ok()
        });
        self.intents
            .record_while(attempt.request, attempt.row, intent, &guarded)
            .map_err(Error::Store)
    }
}

/// Exact scope suffix the Auth caller must request; not a grant.
pub fn authorization_digest(
    intent: &RecordedIntent,
    stamp: horizon_store::nonce::fenced::PolicyStamp,
) -> Result<[u8; 32], intent_signature::Error> {
    let mut hash = Sha256::new();
    hash.update(b"HZIAUTH1");
    hash.update(intent_signature::signing_payload(intent, stamp)?);
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_store::nonce::fenced::PolicyStamp;

    #[test]
    fn write_scope_binds_policy_and_exact_intent() {
        let mut intent = crate::intent_signature::tests::fixture([6; 32]);
        let stamp = PolicyStamp {
            revision: NonZeroU64::MIN,
            fingerprint: [7; 32],
        };
        let original = authorization_digest(&intent, stamp).unwrap();
        let changed = PolicyStamp {
            revision: NonZeroU64::new(2).unwrap(),
            ..stamp
        };
        assert_ne!(authorization_digest(&intent, changed).unwrap(), original);
        intent.binding.intent_nonce = [9; 16];
        assert_ne!(authorization_digest(&intent, stamp).unwrap(), original);
    }
}
