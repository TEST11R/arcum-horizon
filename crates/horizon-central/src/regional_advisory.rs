//! Central library boundary for advisory-only regional requests. No listener,
//! automatic recovery, carrier, bearer ticket, or execution permission.
use crate::zone_policy::{two_phase_guard, PlacementFence, VerifiedZonePolicy};
use horizon_auth::{Client, Denial as AuthDenial, Proofs, RegionalAction};
use horizon_core::{
    advisory::{CurrentGrant, CurrentService, CurrentWorker, RecordedIntent, RegionalSnapshot},
    catalogue::{Name, ZoneKey},
};
use horizon_store::{
    intent::Intents,
    nonce::{
        fenced::{AdviceEvidence, AdviceLookup, AdviceObservation, Fence, PolicyStamp, Snapshot},
        prepare_advisory, AdvisoryPreparationError,
    },
    zone::Registry,
    Error as StorageError,
};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::{num::NonZeroU64, time::SystemTime};

/// Independently authenticated peer and its current enrolled destination.
/// Never construct this from unverified request parameters.
pub struct RegionalPeer<'a> {
    pub principal: &'a Name,
    pub destination: &'a ZoneKey,
    pub key: [u8; 32],
}

pub struct Credentials<'a> {
    pub token: &'a str,
    pub proofs: Proofs<'a>,
    pub peer_signature: &'a [u8],
}

/// The full zone stamp is supplied by the trusted policy producer, not
/// calculated from the one-request projection. The native fence must agree.
pub struct PolicyObservation<'a> {
    pub snapshot: &'a VerifiedZonePolicy,
    pub placement: PlacementFence<'a>,
    pub still_authoritative: &'a dyn Fn() -> bool,
}

/// Policy facts supplied by the independent producer. The retained intent is
/// loaded separately from its immutable native row, never supplied here.
pub(crate) struct PolicyProjection<'a> {
    pub(crate) current_app_key: Option<[u8; 32]>,
    pub(crate) destination: &'a ZoneKey,
    pub(crate) current_region_key: Option<[u8; 32]>,
    pub(crate) service: Option<CurrentService<'a>>,
    pub(crate) grant: Option<CurrentGrant<'a>>,
    pub(crate) worker: Option<CurrentWorker<'a>>,
}

impl<'a> PolicyProjection<'a> {
    pub(crate) fn with_intent(self, intent: &'a RecordedIntent) -> RegionalSnapshot<'a> {
        RegionalSnapshot {
            current_app_key: self.current_app_key,
            destination: self.destination,
            current_region_key: self.current_region_key,
            intent: Some(intent),
            service: self.service,
            grant: self.grant,
            worker: self.worker,
        }
    }
}

/// An independent authorization check for historical disclosure, not a
/// current policy approval or permission to rerun an admission.
pub struct ReceiptObservation<'a> {
    pub original_stamp: PolicyStamp,
    pub still_authorized: &'a dyn Fn() -> bool,
    pub native_ids: [[u8; 16]; 2],
}

pub struct NativeAttempt<'a> {
    pub fence: &'a Fence,
    pub intents: &'a Intents,
    pub intent_ids: [[u8; 16]; 2],
    pub current: &'a Snapshot,
    pub id: [u8; 16],
    pub row: NonZeroU64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Identity,
    Intent,
    Policy,
    Clock,
    Auth(AuthDenial),
    Preparation(AdvisoryPreparationError),
    Store(StorageError),
    Unknown,
}

pub struct RegionalAdvisory<'a> {
    auth: Client,
    placement_registry: &'a Registry,
    policy_producer: [u8; 32],
}

impl<'a> RegionalAdvisory<'a> {
    /// This producer key is pinned by Central's operator, independently of
    /// the regional request, its peer and the candidate declaration.
    pub fn new(auth: Client, policy_producer: [u8; 32], placement_registry: &'a Registry) -> Self {
        Self {
            auth,
            policy_producer,
            placement_registry,
        }
    }

    /// Write the evaluated native nonce result under the fresh two-step
    /// Auth grant. Return only the durable write acknowledgement, not a
    /// routing permit or the outcome of an uncertain submission.
    pub fn record(
        &self,
        peer: &RegionalPeer<'_>,
        original: &AdviceLookup<'_>,
        policy: PolicyObservation<'_>,
        credentials: Credentials<'_>,
        attempt: NativeAttempt<'_>,
    ) -> Result<u64, Error> {
        match_peer(peer, original)?;
        if !policy.snapshot.is_from(&self.policy_producer) {
            return Err(Error::Policy);
        }
        self.placement_registry
            .check_active_origin(policy.placement.evidence)
            .map_err(|_| Error::Policy)?;
        let stamp = policy.snapshot.stamp();
        attempt
            .fence
            .check_snapshot(attempt.current, stamp, peer.destination)
            .map_err(|_| Error::Policy)?;
        if !policy.snapshot.matches_placement(policy.placement.evidence)
            || !separate_attempt_ids(attempt.id, attempt.intent_ids)
        {
            return Err(Error::Policy);
        }
        policy
            .placement
            .validate_ids(std::iter::once(attempt.id).chain(attempt.intent_ids))
            .map_err(|_| Error::Policy)?;
        let start = now().ok_or(Error::Clock)?;
        if !starts_current(Some(start), original.admitted_at_seconds) {
            return Err(Error::Clock);
        }
        let policy_clock = || now().filter(|time| policy.snapshot.is_current_at(*time));
        let authoritative = read_window(start, &policy_clock, policy.still_authoritative);
        if !authoritative() {
            return Err(Error::Policy);
        }
        let projection = policy
            .snapshot
            .project(original.intent)
            .map_err(|_| Error::Policy)?;
        if projection.destination != peer.destination
            || projection.current_region_key != Some(peer.key)
            || projection.current_app_key != Some(original.application_key)
        {
            return Err(Error::Policy);
        }
        let digest = original
            .authorization_digest(&peer.destination.tenant, peer.principal, stamp)
            .map_err(Error::Store)?;
        verify_peer_proof(
            peer.key,
            RegionalAction::Preflight,
            digest,
            &credentials,
            credentials.peer_signature,
        )?;
        let grant = self
            .auth
            .regional_authorize(
                credentials.token,
                peer.principal,
                &peer.destination.tenant,
                (RegionalAction::Preflight, digest),
                credentials.proofs,
            )
            .map_err(Error::Auth)?;
        let allowed = || grant.is_unexpired() && authoritative();
        if !allowed() {
            return Err(Error::Policy);
        }
        let intent = attempt
            .intents
            .load_while(
                attempt.intent_ids[0],
                attempt.intent_ids[1],
                &original.intent.scope.service.app,
                original.intent.intent_nonce,
                &allowed,
            )
            .map_err(Error::Store)?
            .ok_or(Error::Intent)?;
        check_native_intent(&intent, original)?;
        let observed = now().filter(|_| allowed()).ok_or(Error::Policy)?;
        let prepared = prepare_advisory(
            original.intent,
            original.nonce,
            peer.key,
            projection.with_intent(&intent),
            original.admitted_at_seconds,
        )
        .map_err(Error::Preparation)?;
        let clock = || now().filter(|current| *current >= observed);
        let before_deadline =
            || allowed() && clock().is_some_and(|current| current < prepared.deadline());
        let placement_guard = two_phase_guard(&before_deadline, |phase| {
            policy
                .placement
                .confirm(self.placement_registry, phase, &before_deadline)
        });
        attempt
            .fence
            .record_advisory_while(
                attempt.id,
                attempt.row,
                attempt.current,
                stamp,
                &prepared,
                AdviceObservation {
                    clock: &clock,
                    allowed: &placement_guard,
                },
            )
            .map_err(|error| match error {
                StorageError::MutationUnknown => Error::Unknown,
                other => Error::Store(other),
            })
    }

    /// Reconcile the exact original attempt after an uncertain write. Unlike
    /// current admission, this does not check the old 45-second deadline or
    /// require the old policy to still be installed. It never resubmits.
    pub fn read_receipt(
        &self,
        fence: &Fence,
        peer: &RegionalPeer<'_>,
        original: &AdviceLookup<'_>,
        credentials: Credentials<'_>,
        observation: ReceiptObservation<'_>,
    ) -> Result<AdviceEvidence, Error> {
        match_peer(peer, original)?;
        let ids = observation.native_ids;
        if ids[0] == ids[1] || ids.contains(&[0; 16]) || !(observation.still_authorized)() {
            return Err(Error::Policy);
        }
        let started = now().ok_or(Error::Clock)?;
        let digest = original
            .authorization_digest(
                &peer.destination.tenant,
                peer.principal,
                observation.original_stamp,
            )
            .map_err(Error::Store)?;
        verify_peer_proof(
            peer.key,
            RegionalAction::ReceiptRead,
            digest,
            &credentials,
            credentials.peer_signature,
        )?;
        let grant = self
            .auth
            .regional_authorize(
                credentials.token,
                peer.principal,
                &peer.destination.tenant,
                (RegionalAction::ReceiptRead, digest),
                credentials.proofs,
            )
            .map_err(Error::Auth)?;
        let allow = || grant.is_unexpired() && (observation.still_authorized)();
        let allowed = read_window(started, &now, &allow);
        if !allowed() {
            return Err(Error::Policy);
        }
        let evidence = fence
            .inspect_advisory_while(
                ids[0],
                ids[1],
                observation.original_stamp,
                original,
                &allowed,
            )
            .map_err(Error::Store)?;
        if !allowed() {
            return Err(Error::Policy);
        }
        Ok(evidence)
    }
}

fn separate_attempt_ids(commit: [u8; 16], reads: [[u8; 16]; 2]) -> bool {
    commit != [0; 16]
        && !reads.contains(&[0; 16])
        && !reads.contains(&commit)
        && reads[0] != reads[1]
}

fn check_native_intent(stored: &RecordedIntent, original: &AdviceLookup<'_>) -> Result<(), Error> {
    if stored.eligible
        && stored.app_key == original.application_key
        && &stored.binding == original.intent
    {
        Ok(())
    } else {
        Err(Error::Intent)
    }
}

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn starts_current(now: Option<u64>, submitted: u64) -> bool {
    submitted != 0
        && now
            .and_then(|t| t.checked_sub(submitted))
            .is_some_and(|age| age <= 5)
}

/// Domain-separated proof of possession for the exact regional Auth target.
/// Fresh Auth proofs, native nonce uniqueness and placement checks remain
/// independently mandatory. This signature is not a transport credential.
pub fn peer_signing_payload(
    action: RegionalAction,
    digest: [u8; 32],
    token: &str,
    proofs: &Proofs<'_>,
) -> Result<[u8; 73], Error> {
    let (Some(introspect), Some(authorize)) = (proofs.introspect, proofs.authorize) else {
        return Err(Error::Identity);
    };
    if digest == [0; 32]
        || introspect == authorize
        || !(1..=512).contains(&token.len())
        || !(1..=8192).contains(&introspect.len())
        || !(1..=8192).contains(&authorize.len())
    {
        return Err(Error::Identity);
    }
    // Bind one particular pair of independently issued Auth proofs without
    // embedding bearer material in signed payloads or receipts.
    let mut binding = Sha256::new();
    binding.update(b"HZRPAB01");
    for component in [token, introspect, authorize] {
        binding.update((component.len() as u32).to_be_bytes());
        binding.update(component.as_bytes());
    }
    let mut payload = [0; 73];
    payload[..8].copy_from_slice(b"HZRPPR02");
    payload[8] = match action {
        RegionalAction::Preflight => 1,
        RegionalAction::ReceiptRead => 2,
    };
    payload[9..41].copy_from_slice(&digest);
    payload[41..].copy_from_slice(&binding.finalize());
    Ok(payload)
}

fn verify_peer_proof(
    key: [u8; 32],
    action: RegionalAction,
    digest: [u8; 32],
    credentials: &Credentials<'_>,
    signature: &[u8],
) -> Result<(), Error> {
    if key == [0; 32] {
        return Err(Error::Identity);
    }
    let payload = peer_signing_payload(action, digest, credentials.token, &credentials.proofs)?;
    UnparsedPublicKey::new(&ED25519, &key)
        .verify(&payload, signature)
        .map_err(|_| Error::Identity)
}

fn match_peer(peer: &RegionalPeer<'_>, original: &AdviceLookup<'_>) -> Result<(), Error> {
    if peer.key == [0; 32]
        || peer.key != original.region_key
        || peer.destination != &original.intent.scope.destination
    {
        return Err(Error::Identity);
    }
    Ok(())
}

pub(crate) fn read_window<'a>(
    start: u64,
    clock: &'a dyn Fn() -> Option<u64>,
    allowed: &'a dyn Fn() -> bool,
) -> impl Fn() -> bool + 'a {
    let last = std::cell::Cell::new(start);
    let closed = std::cell::Cell::new(false);
    move || {
        if closed.get() {
            return false;
        }
        let open = allowed()
            && clock().is_some_and(|time| {
                if time < last.get() {
                    return false;
                }
                last.set(time);
                true
            });
        closed.set(!open);
        open
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{
        advisory::{IntentBinding, OperationName, OperationScope, WorkerClass},
        catalogue::{AppKey, ServiceKey},
    };

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn regional_proof_binds_operation_and_target_before_auth() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let digest = [5; 32];
        let binding = || Proofs {
            introspect: Some("introspect"),
            authorize: Some("authorize"),
        };
        let signature = signer.sign(
            &peer_signing_payload(RegionalAction::Preflight, digest, "token", &binding()).unwrap(),
        );
        let credentials = Credentials {
            token: "token",
            proofs: binding(),
            peer_signature: signature.as_ref(),
        };
        let attempt = |key, action, hash, proof: &[u8]| {
            verify_peer_proof(key, action, hash, &credentials, proof)
        };
        for substituted in [
            Credentials {
                token: "different",
                proofs: binding(),
                ..credentials
            },
            Credentials {
                proofs: Proofs {
                    introspect: Some("another"),
                    ..binding()
                },
                ..credentials
            },
            Credentials {
                proofs: Proofs {
                    authorize: Some("another"),
                    ..binding()
                },
                ..credentials
            },
            Credentials {
                proofs: Proofs {
                    introspect: Some("authorize"),
                    authorize: Some("introspect"),
                },
                ..credentials
            },
            Credentials {
                proofs: Proofs::default(),
                ..credentials
            },
        ] {
            assert_eq!(
                verify_peer_proof(
                    key,
                    RegionalAction::Preflight,
                    digest,
                    &substituted,
                    signature.as_ref()
                ),
                Err(Error::Identity)
            );
        }
        assert_eq!(
            attempt(key, RegionalAction::Preflight, digest, signature.as_ref()),
            Ok(())
        );
        for (substitute, action, target) in [
            ([9; 32], RegionalAction::Preflight, digest),
            (key, RegionalAction::ReceiptRead, digest),
            (key, RegionalAction::Preflight, [2; 32]),
            (key, RegionalAction::Preflight, [0; 32]),
        ] {
            assert_eq!(
                attempt(substitute, action, target, signature.as_ref()),
                Err(Error::Identity)
            );
        }
        assert_eq!(
            attempt(key, RegionalAction::Preflight, digest, &[]),
            Err(Error::Identity)
        );
    }

    #[test]
    fn a_closed_admission_window_cannot_observe_placement_again() {
        use std::cell::Cell;
        let alive = Cell::new(true);
        let calls = Cell::new(0);
        let allowed = || alive.get();
        let confirm = two_phase_guard(&allowed, |phase| {
            assert_eq!(phase, 0);
            calls.set(calls.get() + 1);
            alive.set(false);
            true
        });
        assert!(!confirm());
        alive.set(true);
        assert!(!confirm());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn regional_peer_must_match_the_exact_original_destination() {
        let destination = ZoneKey {
            tenant: name("tenant"),
            zone: name("region"),
        };
        let intent = IntentBinding {
            scope: OperationScope {
                service: ServiceKey {
                    app: AppKey {
                        zone: destination.clone(),
                        app: name("shop"),
                        deployment: name("one"),
                    },
                    service: name("catalogue"),
                },
                destination: destination.clone(),
                operation: OperationName::parse("browse").unwrap(),
                worker_class: WorkerClass::Passenger,
            },
            intent_nonce: [1; 16],
            payload_sha256: [2; 32],
            worker: name("worker"),
            catalogue_revision: 1,
            grant_revision: 2,
            workflow_revision: 3,
        };
        let original = AdviceLookup {
            intent: &intent,
            nonce: [3; 16],
            application_key: [4; 32],
            region_key: [5; 32],
            admitted_at_seconds: 100,
        };
        let peer = RegionalPeer {
            principal: &name("regional"),
            destination: &destination,
            key: [5; 32],
        };
        assert_eq!(match_peer(&peer, &original), Ok(()));
        let mut stored = RecordedIntent {
            binding: intent.clone(),
            app_key: original.application_key,
            created_at_seconds: 100,
            payload_bytes: 1,
            eligible: true,
        };
        assert_eq!(check_native_intent(&stored, &original), Ok(()));
        stored.binding.workflow_revision += 1;
        assert_eq!(check_native_intent(&stored, &original), Err(Error::Intent));
        stored.binding.workflow_revision -= 1;
        stored.app_key = [7; 32];
        assert_eq!(check_native_intent(&stored, &original), Err(Error::Intent));
        stored.app_key = original.application_key;
        stored.eligible = false;
        assert_eq!(check_native_intent(&stored, &original), Err(Error::Intent));
        assert!(separate_attempt_ids([1; 16], [[2; 16], [3; 16]]));
        assert!(!separate_attempt_ids([1; 16], [[2; 16], [1; 16]]));
        assert!(!separate_attempt_ids([1; 16], [[2; 16], [2; 16]]));

        let wrong = ZoneKey {
            tenant: name("foreign"),
            zone: name("region"),
        };
        let foreign = RegionalPeer {
            destination: &wrong,
            ..peer
        };
        assert_eq!(match_peer(&foreign, &original), Err(Error::Identity));
        let wrong = ZoneKey {
            tenant: name("tenant"),
            zone: name("other"),
        };
        let foreign = RegionalPeer {
            destination: &wrong,
            ..peer
        };
        assert_eq!(match_peer(&foreign, &original), Err(Error::Identity));
        let rotated = RegionalPeer {
            key: [6; 32],
            ..peer
        };
        assert_eq!(match_peer(&rotated, &original), Err(Error::Identity));
    }

    #[test]
    fn a_recovered_clock_or_grant_cannot_reopen_historical_disclosure() {
        use std::cell::Cell;
        let instant = Cell::new(Some(102));
        let authorization = Cell::new(true);
        let clock = || instant.get();
        let live = || authorization.get();
        let first = read_window(100, &clock, &live);
        assert!(first());
        instant.set(Some(101));
        assert!(!first());
        instant.set(Some(105));
        assert!(!first());
        let second = read_window(104, &clock, &live);
        assert!(second());
        authorization.set(false);
        assert!(!second());
        authorization.set(true);
        assert!(!second());
    }

    #[test]
    fn stale_time_cannot_start_admission() {
        assert!(starts_current(Some(105), 100));
        for invalid in [None, Some(99), Some(106)] {
            assert!(!starts_current(invalid, 100));
        }
    }
}
