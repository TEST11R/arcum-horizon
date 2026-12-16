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

/// Open a fresh operator-confirmed empty scope. All lifecycle times come
/// from this object's monotonic clock, not request-supplied timestamps.
/// Dropping the object is not a managed shutdown or exit receipt.
pub struct OperatorSession {
    started: Instant,
    deployment: SignedDeployment,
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

    pub fn launch_approved(&mut self, target: LaunchTarget) -> Result<Instance, supervisor::Error> {
        self.deployment.launch_approved(target, self.now_ms())
    }

    pub fn probe_ssdb(&mut self, instance: Instance) -> Result<(), SsdbProbeError> {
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
    fn elapsed_time_rounds_down_and_saturates_without_wrapping() {
        assert_eq!(millis(Duration::ZERO), 0);
        assert_eq!(millis(Duration::from_micros(1_999)), 1);
        assert_eq!(millis(Duration::from_secs(u64::MAX)), u64::MAX);
    }
}
