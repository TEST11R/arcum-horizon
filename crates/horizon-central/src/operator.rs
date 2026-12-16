//! Local operator's process-owning session. No listener, shell, or remote API.
use crate::{
    components::{AuthProbeError, NativeCanary, SsdbProbeError},
    deployment::{
        AuthChallenge, BaseInspection, DeploymentPaths, LaunchPreflight, LaunchTarget, OpenError,
        OperatorPolicy, SignedDeployment,
    },
    supervisor,
};
use horizon_core::managed::Instance;
use std::time::{Duration, Instant};

const OFFER_LIFETIME: Duration = Duration::from_secs(30);

/// Locally observed launch offer, not a durable authorization or wire token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaunchOffer {
    id: [u8; 16],
    pub target: LaunchTarget,
}

struct PendingOffer<T> {
    id: [u8; 16],
    target: T,
    expires: Instant,
}

impl<T: Copy + Eq> PendingOffer<T> {
    fn offer(id: [u8; 16], target: T, now: Instant) -> Result<Self, supervisor::Error> {
        let expires = now
            .checked_add(OFFER_LIFETIME)
            .ok_or(supervisor::Error::NotAllowed)?;
        Ok(Self {
            id,
            target,
            expires,
        })
    }

    fn consume(
        slot: &mut Option<Self>,
        id: [u8; 16],
        target: T,
        now: Instant,
    ) -> Result<(), supervisor::Error> {
        let current = slot.as_ref().ok_or(supervisor::Error::NotAllowed)?;
        if now >= current.expires {
            *slot = None;
            return Err(supervisor::Error::NotAllowed);
        }
        if current.id != id || current.target != target {
            return Err(supervisor::Error::NotAllowed);
        }
        *slot = None;
        Ok(())
    }
}

/// Open a fresh operator-confirmed empty scope. All lifecycle times come
/// from this object's monotonic clock, not request-supplied timestamps.
/// Dropping the object is not a managed shutdown or exit receipt.
pub struct OperatorSession {
    started: Instant,
    deployment: SignedDeployment,
    pending_launch: Option<PendingOffer<LaunchTarget>>,
}

impl OperatorSession {
    pub fn open_confirmed_empty(
        paths: DeploymentPaths<'_>,
        policy: OperatorPolicy<'_>,
        canary: NativeCanary,
    ) -> Result<Self, OpenError> {
        let deployment = SignedDeployment::open_confirmed_empty_scope(paths, policy, canary)?;
        Ok(Self {
            started: Instant::now(),
            deployment,
            pending_launch: None,
        })
    }

    fn now_ms(&self) -> u64 {
        millis(self.started.elapsed())
    }

    pub fn inspect(&mut self) -> BaseInspection {
        self.deployment.inspect_base(self.now_ms())
    }

    pub fn inspect_launch(&mut self, target: LaunchTarget) -> LaunchPreflight {
        self.deployment.inspect_launch(target, self.now_ms())
    }

    pub fn offer_launch(&mut self, target: LaunchTarget) -> Result<LaunchOffer, supervisor::Error> {
        self.pending_launch = None;
        if self.inspect_launch(target) != LaunchPreflight::Eligible {
            return Err(supervisor::Error::NotAllowed);
        }
        let [id, _] = crate::fresh_ids().map_err(|_| supervisor::Error::RandomUnavailable)?;
        self.pending_launch = Some(PendingOffer::offer(id, target, Instant::now())?);
        Ok(LaunchOffer { id, target })
    }

    pub fn launch_approved(&mut self, offer: LaunchOffer) -> Result<Instance, supervisor::Error> {
        PendingOffer::consume(
            &mut self.pending_launch,
            offer.id,
            offer.target,
            Instant::now(),
        )?;
        self.deployment.launch_approved(offer.target, self.now_ms())
    }

    pub fn probe_ssdb(&mut self, instance: Instance) -> Result<(), SsdbProbeError> {
        self.pending_launch = None;
        self.deployment.probe_ssdb(instance, self.now_ms())
    }

    pub fn probe_auth(
        &mut self,
        instance: Instance,
        challenge: AuthChallenge<'_>,
    ) -> Result<(), AuthProbeError> {
        self.deployment
            .probe_auth(instance, self.now_ms(), challenge)
    }
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_use_offer_rejects_replacements_and_expiry() {
        let start = Instant::now();
        let mut pending = Some(PendingOffer::offer([1; 16], LaunchTarget::Ssdb, start).unwrap());
        assert!(PendingOffer::consume(&mut pending, [2; 16], LaunchTarget::Ssdb, start).is_err());
        assert!(PendingOffer::consume(&mut pending, [1; 16], LaunchTarget::Auth, start).is_err());
        PendingOffer::consume(&mut pending, [1; 16], LaunchTarget::Ssdb, start).unwrap();
        assert!(PendingOffer::consume(&mut pending, [1; 16], LaunchTarget::Ssdb, start).is_err());
        pending = Some(PendingOffer::offer([2; 16], LaunchTarget::Auth, start).unwrap());
        assert!(PendingOffer::consume(
            &mut pending,
            [2; 16],
            LaunchTarget::Auth,
            start + OFFER_LIFETIME
        )
        .is_err());
        assert!(pending.is_none());
    }

    #[test]
    fn elapsed_time_rounds_down_and_saturates_without_wrapping() {
        assert_eq!(millis(Duration::ZERO), 0);
        assert_eq!(millis(Duration::from_micros(1_999)), 1);
        assert_eq!(millis(Duration::from_secs(u64::MAX)), u64::MAX);
    }
}
