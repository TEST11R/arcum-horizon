//! Central library boundary for advisory-only regional requests. No listener,
//! automatic recovery, carrier, bearer ticket, or execution permission.
use horizon_auth::{Client, Denial as AuthDenial, Proofs, RegionalAction};
use horizon_core::{
    advisory::RegionalSnapshot,
    catalogue::{Name, ZoneKey},
};
use horizon_store::{
    nonce::{
        fenced::{AdviceLookup, AdviceObservation, Fence, PolicyStamp, Snapshot},
        prepare_advisory, AdvisoryPreparationError,
    },
    Error as StorageError,
};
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
}

/// The full zone stamp is supplied by the trusted policy producer, not
/// calculated from the one-request projection. The native fence must agree.
pub struct PolicyObservation<'a> {
    pub stamp: PolicyStamp,
    pub projection: RegionalSnapshot<'a>,
    pub still_authoritative: &'a dyn Fn() -> bool,
}

pub struct NativeAttempt<'a> {
    pub fence: &'a Fence,
    pub current: &'a Snapshot,
    pub id: [u8; 16],
    pub row: NonZeroU64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Identity,
    Policy,
    Clock,
    Auth(AuthDenial),
    Preparation(AdvisoryPreparationError),
    Store(StorageError),
    Unknown,
}

pub struct RegionalAdvisory {
    auth: Client,
}

impl RegionalAdvisory {
    pub fn new(auth: Client) -> Self {
        Self { auth }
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
        if attempt.id == [0; 16]
            || !policy_matches(attempt.current.active_stamp(), policy.stamp)
            || policy.projection.destination != peer.destination
            || policy.projection.current_region_key != Some(peer.key)
            || policy.projection.current_app_key != Some(original.application_key)
            || !(policy.still_authoritative)()
        {
            return Err(Error::Policy);
        }
        let start = now().ok_or(Error::Clock)?;
        if !starts_current(Some(start), original.admitted_at_seconds) {
            return Err(Error::Clock);
        }
        let digest = original
            .authorization_digest(&peer.destination.tenant, peer.principal, policy.stamp)
            .map_err(Error::Store)?;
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
        if !grant.is_unexpired() || !(policy.still_authoritative)() {
            return Err(Error::Policy);
        }
        let prepared = prepare_advisory(
            original.intent,
            original.nonce,
            peer.key,
            policy.projection,
            original.admitted_at_seconds,
        )
        .map_err(Error::Preparation)?;
        let allowed = || grant.is_unexpired() && (policy.still_authoritative)();
        let clock = || now().filter(|current| *current >= start);
        attempt
            .fence
            .record_advisory_while(
                attempt.id,
                attempt.row,
                attempt.current,
                policy.stamp,
                &prepared,
                AdviceObservation {
                    clock: &clock,
                    allowed: &allowed,
                },
            )
            .map_err(|error| match error {
                StorageError::MutationUnknown => Error::Unknown,
                other => Error::Store(other),
            })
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

fn policy_matches(active: Option<PolicyStamp>, expected: PolicyStamp) -> bool {
    expected.fingerprint != [0; 32] && active == Some(expected)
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
    fn stale_time_or_a_different_policy_cannot_start_admission() {
        assert!(starts_current(Some(105), 100));
        for invalid in [None, Some(99), Some(106)] {
            assert!(!starts_current(invalid, 100));
        }
        let stamp = PolicyStamp {
            revision: NonZeroU64::MIN,
            fingerprint: [7; 32],
        };
        assert!(policy_matches(Some(stamp), stamp));
        assert!(!policy_matches(None, stamp));
        assert!(!policy_matches(
            Some(stamp),
            PolicyStamp {
                revision: NonZeroU64::new(2).unwrap(),
                ..stamp
            }
        ));
    }
}
