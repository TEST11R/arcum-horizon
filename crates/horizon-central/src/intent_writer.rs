//! An operator-composed application intent writer. No listener, automatic
//! submission, retry, or permission to dispatch the underlying operation.
use crate::{
    intent_signature,
    regional_advisory::read_window,
    zone_catalogue::NativeId,
    zone_policy::{two_phase_guard, IntentCheckError, PlacementFence, VerifiedZonePolicy},
};
use horizon_auth::{Client, Denial, Proofs};
use horizon_core::{advisory::RecordedIntent, catalogue::Name};
use horizon_store::{
    intent::{intent_digest, IntentObservation, Intents},
    nonce::fenced::Fence,
    zone::Registry,
    Error as StoreError,
};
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

/// IDs retained from the original attempt, including the observation that
/// produced its placement evidence. The caller must preserve their history.
pub struct OriginalAttemptIds {
    pub submission: NativeId,
    pub placement_observation: [NativeId; 2],
    pub placement_before: [NativeId; 2],
    pub placement_after: [NativeId; 2],
    pub policy_reads: [[NativeId; 2]; 2],
}

impl Attempt<'_> {
    /// Capture before submission so a lost reply does not lose the IDs needed
    /// for independently authorized readback. This is not durable storage.
    pub fn original_ids(&self) -> OriginalAttemptIds {
        OriginalAttemptIds {
            submission: self.request,
            placement_observation: self.placement.evidence.observation_ids(),
            placement_before: self.placement.before,
            placement_after: self.placement.after,
            policy_reads: self.policy_read_ids,
        }
    }
}

impl OriginalAttemptIds {
    fn validate_read(&self, read: [NativeId; 2]) -> Result<(), StoreError> {
        let mut seen = std::collections::BTreeSet::new();
        for id in std::iter::once(self.submission)
            .chain(self.placement_observation)
            .chain(self.placement_before)
            .chain(self.placement_after)
            .chain(self.policy_reads.into_iter().flatten())
            .chain(read)
        {
            if id == [0; 16] || !seen.insert(id) {
                return Err(StoreError::Rejected);
            }
        }
        Ok(())
    }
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

/// The subject and continuing authority check come from independently trusted
/// Central context. The original application request does not select them.
pub struct HistoricalRead<'a> {
    pub principal: &'a Name,
    pub token: &'a str,
    pub proofs: Proofs<'a>,
    pub clock: &'a dyn Fn() -> Option<u64>,
    pub still_authoritative: &'a dyn Fn() -> bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Inactive,
    Intent(IntentCheckError),
    Auth(Denial),
    RecoveryUnavailable,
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

    /// Read the exact original intent after an uncertain insert. Absence
    /// remains unresolved. This does not verify a key or submit a mutation.
    pub fn reconcile(
        &self,
        original: &OriginalAttemptIds,
        read_ids: [NativeId; 2],
        expected: &RecordedIntent,
        authorization: HistoricalRead<'_>,
    ) -> Result<IntentObservation, Error> {
        original.validate_read(read_ids).map_err(Error::Store)?;
        self.intents
            .check_record_scope(expected)
            .map_err(Error::Store)?;
        let target = intent_digest(expected).map_err(Error::Store)?;
        let start = (authorization.clock)().ok_or(Error::Inactive)?;
        let live = read_window(
            start,
            authorization.clock,
            authorization.still_authoritative,
        );
        if !live() {
            return Err(Error::Inactive);
        }
        let grant = self
            .auth
            .application_intent_read(
                authorization.token,
                authorization.principal,
                &expected.binding.scope.service.app.zone.tenant,
                target,
                authorization.proofs,
            )
            .map_err(Error::Auth)?;
        let unexpired = || grant.is_unexpired();
        let allowed = read_authority_guard(&live, &unexpired);
        self.intents
            .reconcile_while(original.submission, read_ids, expected, &allowed)
            .map_err(Error::Store)
    }

    /// This offline precheck is shared with the application boundary. It
    /// grants neither a catalogue read nor an insert.
    pub(crate) fn precheck<'p>(
        &self,
        policy: &'p VerifiedZonePolicy,
        intent: &RecordedIntent,
        signature: &[u8],
        now: u64,
    ) -> Result<horizon_core::advisory::CurrentService<'p>, Error> {
        self.intents
            .check_record_scope(intent)
            .map_err(Error::Store)?;
        policy
            .check_signed_intent(&self.producer, intent, signature, now)
            .map_err(Error::Intent)?;
        policy
            .service_definition(&intent.binding.scope.service)
            .ok_or(Error::Inactive)
    }

    pub fn record(
        &self,
        policy: &VerifiedZonePolicy,
        intent: &RecordedIntent,
        authorization: Authorization<'_>,
        attempt: Attempt<'_>,
    ) -> Result<u64, Error> {
        self.record_after_preflight(policy, intent, authorization, attempt, || Ok(()))
    }

    /// Reserve local recovery only after signature validation and Auth.
    /// The callback runs once at most and must finish durably before the
    /// first exact native placement/policy checks and any intent insert.
    pub(crate) fn record_after_preflight(
        &self,
        policy: &VerifiedZonePolicy,
        intent: &RecordedIntent,
        authorization: Authorization<'_>,
        attempt: Attempt<'_>,
        reserve: impl FnOnce() -> std::io::Result<()>,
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
        guarded_record(
            &allowed,
            |phase| {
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
            },
            reserve,
            |guard| {
                self.intents
                    .record_while(attempt.request, attempt.row, intent, guard)
            },
        )
    }
}

fn guarded_record(
    allowed: &dyn Fn() -> bool,
    confirm: impl Fn(usize) -> bool,
    reserve: impl FnOnce() -> std::io::Result<()>,
    record: impl FnOnce(&dyn Fn() -> bool) -> Result<u64, StoreError>,
) -> Result<u64, Error> {
    let reserve = std::cell::RefCell::new(Some(reserve));
    let reservation_failed = std::cell::Cell::new(false);
    let guarded = two_phase_guard(allowed, |phase| {
        if phase == 0 {
            let Some(reserve) = reserve.borrow_mut().take() else {
                reservation_failed.set(true);
                return false;
            };
            if reserve().is_err() {
                reservation_failed.set(true);
                return false;
            }
        }
        // Check both the live grant and exact placement after fsync.
        allowed() && confirm(phase)
    });
    let result = record(&guarded);
    if reservation_failed.get() {
        return Err(Error::RecoveryUnavailable);
    }
    result.map_err(Error::Store)
}

fn read_authority_guard<'a>(
    live: &'a dyn Fn() -> bool,
    grant: &'a dyn Fn() -> bool,
) -> impl Fn() -> bool + 'a {
    let denied = std::cell::Cell::new(false);
    move || {
        if denied.get() {
            return false;
        }
        let valid = live() && grant();
        denied.set(!valid);
        valid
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
    fn intent_readback_ids_are_disjoint_from_original_observations() {
        let original = OriginalAttemptIds {
            submission: [1; 16],
            placement_observation: [[2; 16], [3; 16]],
            placement_before: [[4; 16], [5; 16]],
            placement_after: [[6; 16], [7; 16]],
            policy_reads: [[[8; 16], [9; 16]], [[10; 16], [11; 16]]],
        };
        assert_eq!(original.validate_read([[12; 16], [13; 16]]), Ok(()));
        for n in 1..=11 {
            assert_eq!(
                original.validate_read([[12; 16], [n; 16]]),
                Err(StoreError::Rejected)
            );
        }
        assert_eq!(
            original.validate_read([[12; 16]; 2]),
            Err(StoreError::Rejected)
        );
        assert_eq!(
            original.validate_read([[0; 16], [12; 16]]),
            Err(StoreError::Rejected)
        );
    }

    #[test]
    fn native_write_requires_one_durable_reservation_after_preflight() {
        use std::cell::{Cell, RefCell};
        let order = RefCell::new(Vec::new());
        let permitted = Cell::new(true);
        for (grant, placement, durable, revoke, expected) in [
            (
                false,
                true,
                true,
                false,
                Err(Error::Store(StoreError::Rejected)),
            ),
            (
                true,
                false,
                true,
                false,
                Err(Error::Store(StoreError::Rejected)),
            ),
            (true, true, false, false, Err(Error::RecoveryUnavailable)),
            (
                true,
                true,
                true,
                true,
                Err(Error::Store(StoreError::Rejected)),
            ),
            (true, true, true, false, Ok(3)),
        ] {
            permitted.set(grant);
            order.borrow_mut().clear();
            let result = guarded_record(
                &|| permitted.get(),
                |phase| {
                    order
                        .borrow_mut()
                        .push(if phase == 0 { "before" } else { "after" });
                    placement
                },
                || {
                    order.borrow_mut().push("reserve");
                    if revoke {
                        permitted.set(false);
                    }
                    durable
                        .then_some(())
                        .ok_or(std::io::ErrorKind::Other.into())
                },
                |guard| {
                    if !guard() {
                        return Err(StoreError::Rejected);
                    }
                    order.borrow_mut().push("insert");
                    if !guard() {
                        return Err(StoreError::MutationUnknown);
                    }
                    Ok(3)
                },
            );
            assert_eq!(result, expected);
            assert_eq!(
                order.borrow().as_slice(),
                if !grant {
                    &[][..]
                } else if !durable || revoke {
                    &["reserve"][..]
                } else if !placement {
                    &["reserve", "before"][..]
                } else {
                    &["reserve", "before", "insert", "after"][..]
                }
            );
        }
    }

    #[test]
    fn historical_read_denial_cannot_recover_mid_operation() {
        use std::cell::Cell;
        let current = Cell::new(true);
        let grant = || current.get();
        let always = || true;
        let allowed = read_authority_guard(&always, &grant);
        assert!(allowed());
        current.set(false);
        assert!(!allowed());
        current.set(true);
        assert!(!allowed());
        let live = Cell::new(true);
        let check = || live.get();
        let allowed = read_authority_guard(&check, &always);
        assert!(allowed());
        live.set(false);
        assert!(!allowed());
        live.set(true);
        assert!(!allowed());
    }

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
