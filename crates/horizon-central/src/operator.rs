//! Local operator's process-owning session. No listener, shell, or remote API.
use crate::{
    components::{AuthProbeError, NativeCanary, SsdbProbeError},
    deployment::{
        AuthChallenge, BaseAvailability, BaseInspection, DeploymentPaths, LaunchPreflight,
        LaunchTarget, OpenError, OperatorPolicy, ShutdownAdvance, ShutdownProgress,
        SignedDeployment,
    },
    supervisor,
};
use horizon_core::managed::{Component, Instance, Process, Status};
use std::time::{Duration, Instant};

const OFFER_LIFETIME: Duration = Duration::from_secs(30);

/// Locally observed launch offer, not a durable authorization or wire token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaunchOffer {
    id: [u8; 16],
    pub target: LaunchTarget,
}

/// Consent to stop one exact locally owned invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopOffer {
    id: [u8; 16],
    pub component: Component,
    pub instance: Instance,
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

#[derive(Debug)]
pub enum LocalAuthProbeError {
    Input,
    Probe(AuthProbeError),
}

/// An explicit close never sends a stop. If evidence is incomplete it
/// returns the same session so the owner can keep observing it.
pub enum CloseOutcome {
    Closed(Box<BaseInspection>),
    StillOpen {
        session: Box<OperatorSession>,
        inspection: Box<BaseInspection>,
        progress: ShutdownProgress,
    },
}

/// In-memory evidence that the pair owned at the start of shutdown was
/// reaped. Not an empty-host claim, graceful-drain proof, or durable receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaseShutdownEvidence {
    pub release_sequence: u64,
    pub manifest_digest: [u8; 32],
    pub ssdb_exit: (Instance, std::process::ExitStatus),
    pub auth_exit: (Instance, std::process::ExitStatus),
    pub base_was_ready: bool,
}

/// An observed close with held directory identities, but no service custody
/// or retained cooperative lock. The observation is process-local.
pub struct ClosedBase {
    evidence: BaseShutdownEvidence,
    release_authority: [u8; 32],
    catalogue: crate::components::NativeCanaryBinding,
    scope: crate::deployment_scope::ScopeWitness,
}

impl ClosedBase {
    pub fn evidence(&self) -> BaseShutdownEvidence {
        self.evidence
    }

    pub(crate) fn matches_release(
        &self,
        sequence: u64,
        key: &[u8; 32],
        manifest: &[u8; 32],
    ) -> bool {
        sequence == self.evidence.release_sequence
            && *manifest == self.evidence.manifest_digest
            && *key == self.release_authority
    }

    pub(crate) fn check_reacquired(&self, next: &OperatorSession) -> std::io::Result<()> {
        if next.deployment.catalogue_binding() != self.catalogue {
            return Err(std::io::Error::other(
                "reopen changed its native catalogue canary",
            ));
        }
        next.deployment.check_reopen(&self.scope)
    }

    /// Does not re-lock the directories or prove anything about processes.
    pub fn check_original_state(&self) -> std::io::Result<()> {
        self.scope.check_original_paths()
    }
}

/// Process-local observation of the reopened signed pair, after its own
/// fresh SSDB catalogue and Auth probes. Not a crash or release certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaseRecoveryObservation {
    pub previous_shutdown: BaseShutdownEvidence,
    pub current_ssdb: Instance,
    pub current_auth: Instance,
}

/// A recommendation from owned observations, not a credential or approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommissioningStep {
    ScopeLost,
    ShuttingDown(ShutdownProgress),
    LaunchReview(LaunchTarget, LaunchPreflight),
    ProbeSsdb(Instance),
    ProbeAuthWithScopedChallenge(Instance),
    Reconcile(Component),
    BasePairReady,
}

/// Open a fresh operator-confirmed empty scope. All lifecycle times come
/// from this object's monotonic clock, not request-supplied timestamps.
/// Dropping the object is not a managed shutdown or exit receipt.
pub struct OperatorSession {
    started: Instant,
    deployment: SignedDeployment,
    app_auth_profile: Option<crate::operator_plan::AuthProfile>,
    pending_launch: Option<PendingOffer<LaunchTarget>>,
    pending_stop: Option<PendingOffer<(Component, Instance)>>,
    shutdown_started: bool,
    shutdown_pair: Option<[Instance; 2]>,
    base_ready_before_shutdown: bool,
    reopened_from: Option<BaseShutdownEvidence>,
}

impl OperatorSession {
    pub fn open_confirmed_empty(
        paths: DeploymentPaths<'_>,
        policy: OperatorPolicy<'_>,
        canary: NativeCanary,
    ) -> Result<Self, OpenError> {
        Self::open_pinned(paths, policy, canary, None)
    }

    pub(crate) fn open_pinned(
        paths: DeploymentPaths<'_>,
        policy: OperatorPolicy<'_>,
        canary: NativeCanary,
        expected_manifest: Option<&[u8; 32]>,
    ) -> Result<Self, OpenError> {
        let deployment = SignedDeployment::open_confirmed_empty_scope_pinned(
            paths,
            policy,
            canary,
            expected_manifest,
        )?;
        Ok(Self {
            started: Instant::now(),
            deployment,
            app_auth_profile: None,
            pending_launch: None,
            pending_stop: None,
            shutdown_started: false,
            shutdown_pair: None,
            base_ready_before_shutdown: false,
            reopened_from: None,
        })
    }

    pub(crate) fn with_recovery_origin(mut self, prior: BaseShutdownEvidence) -> Self {
        self.reopened_from = Some(prior);
        self
    }

    /// Return only current observations; an expired probe, new shutdown
    /// request or lost scope cannot leave a cached recovery result here.
    pub fn observe_recovery(&mut self) -> Option<BaseRecoveryObservation> {
        let prior = self.reopened_from?;
        if self.shutdown_started {
            return None;
        }
        recovery_observation(prior, &self.inspect())
    }

    fn now_ms(&self) -> u64 {
        millis(self.started.elapsed())
    }

    pub fn inspect(&mut self) -> BaseInspection {
        self.deployment.inspect_base(self.now_ms())
    }

    pub(crate) fn with_app_auth_profile(
        mut self,
        profile: crate::operator_plan::AuthProfile,
    ) -> Self {
        self.app_auth_profile = Some(profile);
        self
    }

    pub(crate) fn matches_app_auth_profile(
        &self,
        profile: &crate::operator_plan::AuthProfile,
    ) -> bool {
        self.app_auth_profile.as_ref() == Some(profile)
    }

    /// A process-local guard for one app submission. It cannot substitute
    /// for the operator approval, Auth decision or native policy readback.
    pub(crate) fn application_pair(
        &mut self,
        sequence: u64,
        signer: &[u8; 32],
        manifest: &[u8; 32],
        ssdb: &std::path::Path,
        auth: &std::path::Path,
    ) -> Option<[Instance; 2]> {
        if self.shutdown_started
            || self.deployment.release_authority() != *signer
            || !self.deployment.matches_state_paths(ssdb, auth)
        {
            return None;
        }
        ready_application_pair(sequence, manifest, &self.inspect())
    }

    /// Read current commissioning progress without offering, launching or
    /// probing a service. The returned step must never be dispatched blindly.
    pub fn commissioning_step(&mut self) -> CommissioningStep {
        let shutdown = self.shutdown_progress();
        let report = self.inspect();
        commissioning_step(&report, shutdown, |target| self.inspect_launch(target))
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

    /// Close the operator session to further launches and fresh app probes.
    /// This is not permission to signal any child.
    pub fn begin_shutdown(&mut self) {
        if !self.shutdown_started {
            let report = self.inspect();
            self.shutdown_pair = owned_base_pair(&report);
            self.base_ready_before_shutdown =
                report.availability == BaseAvailability::ReadyBasePair;
            self.shutdown_started = true;
        }
        self.pending_launch = None;
        self.pending_stop = None;
        self.deployment.begin_shutdown();
    }

    pub fn shutdown_progress(&mut self) -> ShutdownProgress {
        self.deployment.shutdown_progress(self.now_ms())
    }

    /// Distinguish observed exits of the originally owned pair from an
    /// already-empty scope, unresolved cleanup, or historical exits.
    pub fn shutdown_evidence(&mut self) -> Option<BaseShutdownEvidence> {
        let pair = self.shutdown_pair?;
        let progress = self.shutdown_progress();
        let report = self.inspect();
        shutdown_evidence(pair, &report, progress, self.base_ready_before_shutdown)
    }

    /// Return a restart baseline only for the exact observed shutdown.
    /// A failure keeps the original session and its cooperative locks.
    pub fn close_for_reopen(mut self) -> Result<ClosedBase, Box<Self>> {
        let Some(evidence) = self.shutdown_evidence() else {
            return Err(Box::new(self));
        };
        match self.deployment.scope_witness() {
            Ok(scope) => Ok(ClosedBase {
                evidence,
                scope,
                release_authority: self.deployment.release_authority(),
                catalogue: self.deployment.catalogue_binding(),
            }),
            Err(_) => Err(Box::new(self)),
        }
    }

    /// Release the cooperative scope only after an explicitly requested
    /// shutdown is confirmed. No child ownership is assumed from drop.
    pub fn close(mut self) -> CloseOutcome {
        let report = self.inspect();
        let progress = self.shutdown_progress();
        if can_close(&report, progress) {
            CloseOutcome::Closed(Box::new(report))
        } else {
            CloseOutcome::StillOpen {
                session: Box::new(self),
                inspection: Box::new(report),
                progress,
            }
        }
    }

    pub fn offer_stop(&mut self) -> Result<StopOffer, supervisor::Error> {
        self.pending_stop = None;
        let ShutdownProgress::StopEligible(component, instance) = self.shutdown_progress() else {
            return Err(supervisor::Error::NotAllowed);
        };
        let [id, _] = crate::fresh_ids().map_err(|_| supervisor::Error::RandomUnavailable)?;
        self.pending_stop = Some(PendingOffer::offer(
            id,
            (component, instance),
            Instant::now(),
        )?);
        Ok(StopOffer {
            id,
            component,
            instance,
        })
    }

    pub fn stop_approved(
        &mut self,
        offer: StopOffer,
    ) -> Result<ShutdownAdvance, supervisor::Error> {
        let target = (offer.component, offer.instance);
        PendingOffer::consume(&mut self.pending_stop, offer.id, target, Instant::now())?;
        self.deployment
            .advance_shutdown(Some(target), self.now_ms())
    }

    pub fn probe_ssdb(&mut self, instance: Instance) -> Result<(), SsdbProbeError> {
        self.pending_launch = None;
        self.deployment.probe_ssdb(instance, self.now_ms())
    }

    /// Use a fresh, private challenge from the independently authorized
    /// Auth caller. Credentials are never supplied as operator arguments.
    /// A malformed challenge never refreshes readiness.
    pub fn probe_auth_from_private_file(
        &mut self,
        instance: Instance,
        key: &horizon_core::catalogue::ServiceKey,
        path: &std::path::Path,
    ) -> Result<(), LocalAuthProbeError> {
        use horizon_auth::Proofs;
        use horizon_core::catalogue::Name;
        use std::{io::Read, os::unix::fs::MetadataExt};
        const MAX: u64 = 128 + 512 + 8192 + 8192 + 4;
        let mut bytes = Vec::new();
        let file = crate::components::open_operator_staging(path)
            .map_err(|_| LocalAuthProbeError::Input)?;
        if file
            .metadata()
            .map_err(|_| LocalAuthProbeError::Input)?
            .nlink()
            != 1
        {
            return Err(LocalAuthProbeError::Input);
        }
        file.take(MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| LocalAuthProbeError::Input)?;
        if bytes.len() as u64 > MAX {
            return Err(LocalAuthProbeError::Input);
        }
        let normalized = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or(LocalAuthProbeError::Input)?;
        let mut rows = normalized.split('\n');
        let mut next = || {
            rows.next()
                .filter(|s| !s.is_empty())
                .ok_or(LocalAuthProbeError::Input)
        };
        let principal = Name::parse(next()?).map_err(|_| LocalAuthProbeError::Input)?;
        let (token, introspect, authorize) = (next()?, next()?, next()?);
        if rows.next().is_some() || introspect == authorize {
            return Err(LocalAuthProbeError::Input);
        }
        self.probe_auth(
            instance,
            AuthChallenge {
                token,
                principal: &principal,
                key,
                proofs: Proofs {
                    introspect: Some(introspect),
                    authorize: Some(authorize),
                },
            },
        )
        .map_err(LocalAuthProbeError::Probe)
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

fn commissioning_step(
    report: &BaseInspection,
    shutdown: ShutdownProgress,
    launch: impl FnOnce(LaunchTarget) -> LaunchPreflight,
) -> CommissioningStep {
    use CommissioningStep as Step;
    if report.availability == BaseAvailability::ScopeLost {
        return Step::ScopeLost;
    }
    if shutdown != ShutdownProgress::NotRequested {
        return Step::ShuttingDown(shutdown);
    }
    for (component, target) in [
        (Component::Ssdb, LaunchTarget::Ssdb),
        (Component::Auth, LaunchTarget::Auth),
    ] {
        let slot = &report.components[component as usize];
        match (slot.process, slot.status) {
            (Process::Owned(_), Status::Ready) => continue,
            (Process::Stopped, Status::Stopped) => {
                return Step::LaunchReview(target, launch(target));
            }
            (Process::Owned(instance), Status::AwaitingFreshProbe | Status::NotReady) => {
                return match component {
                    Component::Ssdb => Step::ProbeSsdb(instance),
                    _ => Step::ProbeAuthWithScopedChallenge(instance),
                };
            }
            _ => return Step::Reconcile(component),
        }
    }
    if report.availability == BaseAvailability::ReadyBasePair {
        Step::BasePairReady
    } else {
        Step::Reconcile(Component::Auth)
    }
}

fn owned_base_pair(report: &BaseInspection) -> Option<[Instance; 2]> {
    if report.availability == BaseAvailability::ScopeLost {
        return None;
    }
    let owned = |component: Component| {
        let slot = &report.components[component as usize];
        match slot.process {
            Process::Owned(instance) if slot.component == component => Some(instance),
            _ => None,
        }
    };
    Some([owned(Component::Ssdb)?, owned(Component::Auth)?])
}

fn ready_application_pair(
    sequence: u64,
    manifest: &[u8; 32],
    report: &BaseInspection,
) -> Option<[Instance; 2]> {
    if report.availability != BaseAvailability::ReadyBasePair
        || report.release_sequence != sequence
        || report.manifest_digest != *manifest
        || [Component::Ssdb, Component::Auth]
            .iter()
            .any(|&component| report.components[component as usize].status != Status::Ready)
    {
        return None;
    }
    let [ssdb, auth] = owned_base_pair(report)?;
    (ssdb.run_id != auth.run_id).then_some([ssdb, auth])
}

fn recovery_observation(
    prior: BaseShutdownEvidence,
    report: &BaseInspection,
) -> Option<BaseRecoveryObservation> {
    if !prior.base_was_ready
        || report.availability != BaseAvailability::ReadyBasePair
        || report.release_sequence != prior.release_sequence
        || report.manifest_digest != prior.manifest_digest
    {
        return None;
    }
    let [ssdb, auth] = owned_base_pair(report)?;
    let prior_ids = [prior.ssdb_exit.0.run_id, prior.auth_exit.0.run_id];
    if [ssdb.digest, auth.digest] != [prior.ssdb_exit.0.digest, prior.auth_exit.0.digest]
        || ssdb.run_id == auth.run_id
        || prior_ids.contains(&ssdb.run_id)
        || prior_ids.contains(&auth.run_id)
    {
        return None;
    }
    Some(BaseRecoveryObservation {
        previous_shutdown: prior,
        current_ssdb: ssdb,
        current_auth: auth,
    })
}

fn shutdown_evidence(
    [ssdb, auth]: [Instance; 2],
    report: &BaseInspection,
    progress: ShutdownProgress,
    base_was_ready: bool,
) -> Option<BaseShutdownEvidence> {
    if !can_close(report, progress) {
        return None;
    }
    let matched = |component: Component, expected| {
        let slot = &report.components[component as usize];
        slot.last_observed_exit
            .filter(|(instance, _)| slot.component == component && *instance == expected)
    };
    Some(BaseShutdownEvidence {
        release_sequence: report.release_sequence,
        manifest_digest: report.manifest_digest,
        ssdb_exit: matched(Component::Ssdb, ssdb)?,
        auth_exit: matched(Component::Auth, auth)?,
        base_was_ready,
    })
}

fn can_close(report: &BaseInspection, progress: ShutdownProgress) -> bool {
    progress == ShutdownProgress::Complete
        && report.availability != BaseAvailability::ScopeLost
        && report
            .components
            .iter()
            .all(|slot| slot.process == Process::Stopped)
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_submission_guard_requires_the_exact_current_owned_pair() {
        use crate::deployment::ComponentInspection;
        use std::num::NonZeroU128;
        let ssdb = Instance {
            digest: [4; 32],
            run_id: NonZeroU128::new(1).unwrap(),
        };
        let auth = Instance {
            digest: [5; 32],
            run_id: NonZeroU128::new(2).unwrap(),
        };
        let mut report = BaseInspection {
            release_sequence: 3,
            manifest_digest: [9; 32],
            availability: BaseAvailability::ReadyBasePair,
            components: Component::ALL.map(|component| ComponentInspection {
                component,
                status: Status::Stopped,
                process: Process::Stopped,
                last_observed_exit: None,
            }),
        };
        for (component, instance) in [(Component::Ssdb, ssdb), (Component::Auth, auth)] {
            report.components[component as usize].process = Process::Owned(instance);
            report.components[component as usize].status = Status::Ready;
        }
        let guard = |r: &BaseInspection| ready_application_pair(3, &[9; 32], r);
        assert_eq!(guard(&report), Some([ssdb, auth]));
        assert_eq!(ready_application_pair(4, &[9; 32], &report), None);
        assert_eq!(ready_application_pair(3, &[8; 32], &report), None);
        for availability in [BaseAvailability::Waiting, BaseAvailability::ScopeLost] {
            let changed = BaseInspection {
                availability,
                ..report
            };
            assert_eq!(guard(&changed), None);
        }
        let mut changed = report;
        changed.components[Component::Auth as usize].status = Status::AwaitingFreshProbe;
        assert_eq!(guard(&changed), None);
        let mut replaced = report;
        replaced.components[Component::Auth as usize].process = Process::Owned(Instance {
            run_id: NonZeroU128::new(3).unwrap(),
            ..auth
        });
        assert_ne!(guard(&replaced), guard(&report));
        replaced.components[Component::Auth as usize].process = Process::Unknown;
        assert_eq!(guard(&replaced), None);
    }

    #[test]
    fn commissioning_follows_the_exact_owned_pair_in_dependency_order() {
        use crate::deployment::ComponentInspection;
        let mut report = BaseInspection {
            release_sequence: 3,
            manifest_digest: [9; 32],
            availability: BaseAvailability::Waiting,
            components: Component::ALL.map(|component| ComponentInspection {
                component,
                status: Status::Stopped,
                process: Process::Stopped,
                last_observed_exit: None,
            }),
        };
        let instance = Instance {
            digest: [8; 32],
            run_id: std::num::NonZeroU128::MIN,
        };
        let step = |report: &BaseInspection| {
            commissioning_step(report, ShutdownProgress::NotRequested, |_| {
                LaunchPreflight::Eligible
            })
        };
        assert_eq!(
            step(&report),
            CommissioningStep::LaunchReview(LaunchTarget::Ssdb, LaunchPreflight::Eligible)
        );
        let ssdb = Component::Ssdb as usize;
        let auth = Component::Auth as usize;
        report.components[ssdb].process = Process::Owned(instance);
        report.components[ssdb].status = Status::AwaitingFreshProbe;
        assert_eq!(step(&report), CommissioningStep::ProbeSsdb(instance));
        report.components[ssdb].status = Status::Ready;
        assert_eq!(
            step(&report),
            CommissioningStep::LaunchReview(LaunchTarget::Auth, LaunchPreflight::Eligible)
        );
        report.components[auth].process = Process::Owned(instance);
        report.components[auth].status = Status::NotReady;
        assert_eq!(
            step(&report),
            CommissioningStep::ProbeAuthWithScopedChallenge(instance)
        );
        report.components[auth].status = Status::Ready;
        report.availability = BaseAvailability::ReadyBasePair;
        assert_eq!(step(&report), CommissioningStep::BasePairReady);
        report.components[ssdb].process = Process::Unknown;
        assert_eq!(step(&report), CommissioningStep::Reconcile(Component::Ssdb));
        assert_eq!(
            commissioning_step(&report, ShutdownProgress::WaitingForExit, |_| panic!()),
            CommissioningStep::ShuttingDown(ShutdownProgress::WaitingForExit)
        );
        report.availability = BaseAvailability::ScopeLost;
        assert_eq!(step(&report), CommissioningStep::ScopeLost);
    }

    #[test]
    fn dropping_a_snapshot_cannot_stand_in_for_observed_close() {
        use crate::deployment::ComponentInspection;
        use horizon_core::managed::Status;
        let mut report = BaseInspection {
            release_sequence: 3,
            manifest_digest: [9; 32],
            availability: BaseAvailability::Waiting,
            components: Component::ALL.map(|component| ComponentInspection {
                component,
                status: Status::Stopped,
                process: Process::Stopped,
                last_observed_exit: None,
            }),
        };
        assert!(!can_close(&report, ShutdownProgress::NotRequested));
        assert!(!can_close(
            &report,
            ShutdownProgress::UnresolvedEndpoint(Component::Ssdb)
        ));
        assert!(can_close(&report, ShutdownProgress::Complete));
        report.components[Component::Auth as usize].process = Process::Unknown;
        assert!(!can_close(&report, ShutdownProgress::Complete));
        report.components[Component::Auth as usize].process = Process::Stopped;
        report.availability = BaseAvailability::ScopeLost;
        assert!(!can_close(&report, ShutdownProgress::Complete));
    }

    #[test]
    fn shutdown_evidence_rejects_old_exits_and_preserves_observed_status() {
        use crate::deployment::ComponentInspection;
        use std::os::unix::process::ExitStatusExt;
        let ssdb = Instance {
            digest: [1; 32],
            run_id: std::num::NonZeroU128::MIN,
        };
        let auth = Instance {
            digest: [2; 32],
            run_id: std::num::NonZeroU128::new(2).unwrap(),
        };
        let pair = [ssdb, auth];
        let mut report = BaseInspection {
            release_sequence: 7,
            manifest_digest: [9; 32],
            availability: BaseAvailability::Waiting,
            components: Component::ALL.map(|component| ComponentInspection {
                component,
                status: Status::Stopped,
                process: Process::Stopped,
                last_observed_exit: None,
            }),
        };
        assert!(owned_base_pair(&report).is_none());
        report.components[0].process = Process::Owned(ssdb);
        report.components[1].process = Process::Owned(auth);
        assert_eq!(owned_base_pair(&report), Some(pair));
        assert!(shutdown_evidence(pair, &report, ShutdownProgress::Complete, true).is_none());
        report.components[0].process = Process::Stopped;
        report.components[1].process = Process::Stopped;
        let normal = std::process::ExitStatus::from_raw(0);
        let term = std::process::ExitStatus::from_raw(15);
        report.components[0].last_observed_exit = Some((ssdb, normal));
        report.components[1].last_observed_exit = Some((ssdb, term));
        assert!(shutdown_evidence(pair, &report, ShutdownProgress::Complete, true).is_none());
        report.components[1].last_observed_exit = Some((auth, term));
        assert!(shutdown_evidence(pair, &report, ShutdownProgress::WaitingForExit, true).is_none());
        let result = shutdown_evidence(pair, &report, ShutdownProgress::Complete, true).unwrap();
        assert_eq!(result.ssdb_exit, (ssdb, normal));
        assert_eq!(result.auth_exit, (auth, term));
        assert!(!result.auth_exit.1.success());
        report.availability = BaseAvailability::ScopeLost;
        assert!(shutdown_evidence(pair, &report, ShutdownProgress::Complete, true).is_none());
    }

    #[test]
    fn recovery_only_observes_distinct_fresh_instances_after_a_ready_base() {
        use crate::deployment::ComponentInspection;
        use std::os::unix::process::ExitStatusExt;
        let invocation = |digest, n| Instance {
            digest: [digest; 32],
            run_id: std::num::NonZeroU128::new(n).unwrap(),
        };
        let exit = std::process::ExitStatus::from_raw(0);
        let prior = BaseShutdownEvidence {
            release_sequence: 8,
            manifest_digest: [8; 32],
            ssdb_exit: (invocation(1, 1), exit),
            auth_exit: (invocation(2, 2), exit),
            base_was_ready: true,
        };
        let mut report = BaseInspection {
            release_sequence: 8,
            manifest_digest: [8; 32],
            availability: BaseAvailability::Waiting,
            components: Component::ALL.map(|component| ComponentInspection {
                component,
                status: Status::Stopped,
                process: Process::Stopped,
                last_observed_exit: None,
            }),
        };
        assert!(recovery_observation(prior, &report).is_none());
        report.availability = BaseAvailability::ReadyBasePair;
        report.components[0].process = Process::Owned(invocation(1, 3));
        report.components[1].process = Process::Owned(prior.auth_exit.0);
        assert!(recovery_observation(prior, &report).is_none());
        report.components[1].process = Process::Owned(invocation(2, 4));
        let result = recovery_observation(prior, &report).unwrap();
        assert_eq!(result.current_auth, invocation(2, 4));
        assert!(recovery_observation(
            BaseShutdownEvidence {
                base_was_ready: false,
                ..prior
            },
            &report
        )
        .is_none());
        report.availability = BaseAvailability::ScopeLost;
        assert!(recovery_observation(prior, &report).is_none());
    }

    #[test]
    fn stop_offer_names_the_invocation_not_just_the_component() {
        let now = Instant::now();
        let old = Instance {
            digest: [8; 32],
            run_id: std::num::NonZeroU128::MIN,
        };
        let replacement = Instance {
            run_id: std::num::NonZeroU128::new(2).unwrap(),
            ..old
        };
        let mut stop = Some(PendingOffer::offer([3; 16], (Component::Auth, old), now).unwrap());
        assert!(
            PendingOffer::consume(&mut stop, [3; 16], (Component::Auth, replacement), now).is_err()
        );
        assert!(PendingOffer::consume(&mut stop, [3; 16], (Component::Ssdb, old), now).is_err());
        PendingOffer::consume(&mut stop, [3; 16], (Component::Auth, old), now).unwrap();
        assert!(PendingOffer::consume(&mut stop, [3; 16], (Component::Auth, old), now).is_err());
    }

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
