//! Local managed child lifecycle. All launch/shutdown adapters and probe
//! producers are trusted operator code, never supplied by network callers.
use horizon_core::managed::{
    Action, Component, Goal, Instance, Managed, Observation, Probe, Process, Status,
};
use std::{
    io,
    num::NonZeroU128,
    process::{Child, ExitStatus},
    time::{Duration, Instant, SystemTime},
};

#[derive(Debug)]
pub enum Error {
    NotAllowed,
    StaleInstance,
    ActionOutcomeUnknown(io::Error),
    RandomUnavailable,
}

/// Shutdown observations are not a durable record and never adopt a process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownProgress {
    NotRequested,
    StopEligible(Component, Instance),
    WaitingForExit,
    UnconfirmedStop(Component, Instance),
    UnresolvedProcess(Component),
    /// Deployment-local checks could not establish exclusive endpoint custody.
    UnresolvedEndpoint(Component),
    /// The state scope no longer names the directories admitted at startup.
    ScopeUnavailable,
    Complete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopState {
    NotRequested,
    Applied,
    Unconfirmed,
}

#[derive(Clone, Copy)]
struct ProbeDeadline {
    monotonic: Instant,
    wall: Option<SystemTime>,
}

impl ProbeDeadline {
    fn for_authorization(
        monotonic: Instant,
        wall: SystemTime,
        validity: SystemTime,
        issuer_deadline: Instant,
    ) -> Option<Self> {
        let remaining = validity.duration_since(wall).ok()?;
        if remaining.is_zero() {
            return None;
        }
        Some(Self {
            monotonic: monotonic.checked_add(remaining)?.min(issuer_deadline),
            wall: Some(validity),
        })
    }

    fn expired(self, observed_at: Instant, wall: SystemTime) -> bool {
        observed_at >= self.monotonic || self.wall.is_some_and(|until| wall >= until)
    }
}

struct Owned {
    child: Child,
    instance: Instance,
    probe: Option<Probe>,
    probe_deadline: Option<ProbeDeadline>,
    pending_probe_start: Option<Instant>,
    last_probe_ms: Option<u64>,
    stop: StopState,
}

enum Slot {
    Stopped,
    Unknown,
    Owned(Box<Owned>),
}

/// One poll of the owned process slots. Historical exits are not current
/// process state, and neither is a successful readiness probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComponentInspection {
    pub component: Component,
    pub status: Status,
    pub process: Process,
    pub last_observed_exit: Option<(Instance, ExitStatus)>,
}

pub struct Supervisor {
    managed: Managed,
    slots: [Slot; 4],
    last_exit: [Option<(Instance, ExitStatus)>; 4],
    shutting_down: bool,
    clock_floor_ms: u64,
}

impl Supervisor {
    /// The caller must own an exclusive, freshly verified empty deployment
    /// scope. This constructor must not adopt pre-existing host processes.
    pub fn for_confirmed_empty_scope(managed: Managed) -> Self {
        Self {
            managed,
            slots: std::array::from_fn(|_| Slot::Stopped),
            last_exit: [None; 4],
            shutting_down: false,
            clock_floor_ms: 0,
        }
    }

    /// Permanently inhibit launches and new readiness evidence on this
    /// supervisor. This is idempotent and does not send any stop request.
    /// Only a newly verified empty deployment may get a new supervisor.
    pub fn begin_shutdown(&mut self) {
        self.shutting_down = true;
        for slot in &mut self.slots {
            if let Slot::Owned(owned) = slot {
                owned.probe = None;
            }
        }
    }

    /// Poll owned processes and report the next authorized stop without
    /// issuing it. Missing observations never count as confirmed exit.
    pub fn shutdown_progress(&mut self, now_ms: u64) -> ShutdownProgress {
        if !self.shutting_down {
            return ShutdownProgress::NotRequested;
        }
        let now_ms = self.advance_clock(now_ms);
        let found = self.observe_at(now_ms);
        if let Some(component) = Component::ALL
            .into_iter()
            .rev()
            .find(|component| found[*component as usize].process == Process::Unknown)
        {
            return ShutdownProgress::UnresolvedProcess(component);
        }
        if found.iter().all(|slot| slot.process == Process::Stopped) {
            return ShutdownProgress::Complete;
        }
        if let Some((component, instance)) = self.eligible_stops(&found, now_ms).next() {
            return ShutdownProgress::StopEligible(component, instance);
        }
        for component in Component::ALL.into_iter().rev() {
            if let Slot::Owned(owned) = &self.slots[component as usize] {
                if owned.stop == StopState::Unconfirmed {
                    return ShutdownProgress::UnconfirmedStop(component, owned.instance);
                }
            }
        }
        ShutdownProgress::WaitingForExit
    }

    fn eligible_stops(
        &self,
        found: &[Observation; 4],
        now_ms: u64,
    ) -> impl Iterator<Item = (Component, Instance)> + '_ {
        self.managed.plan(Goal::Stop, found, now_ms).into_iter().filter_map(|action| match action {
            Action::Stop(component, instance) if
                !matches!(&self.slots[component as usize], Slot::Owned(owned) if owned.stop != StopState::NotRequested) => {
                    Some((component, instance))
                }
            _ => None,
        })
    }

    /// Return only local readiness evidence; never infer readiness from a PID.
    pub fn status(&mut self, now_ms: u64) -> [Status; 4] {
        let now_ms = self.advance_clock(now_ms);
        let found = self.observe_at(now_ms);
        self.managed.status(&found, now_ms)
    }

    /// Poll all slots once and report process state, effective readiness
    /// and already reaped exits from the same observation.
    pub fn inspect(&mut self, now_ms: u64) -> [ComponentInspection; 4] {
        let now_ms = self.advance_clock(now_ms);
        let found = self.observe_at(now_ms);
        let statuses = self.managed.status(&found, now_ms);
        Component::ALL.map(|component| {
            let idx = component as usize;
            ComponentInspection {
                component,
                status: statuses[idx],
                process: found[idx].process,
                last_observed_exit: self.last_exit[idx],
            }
        })
    }

    pub fn plan(&mut self, goal: Goal, now_ms: u64) -> Vec<Action> {
        let now_ms = self.advance_clock(now_ms);
        let found = self.observe_at(now_ms);
        if self.shutting_down && goal == Goal::Run {
            return Vec::new();
        }
        if goal == Goal::Stop {
            self.eligible_stops(&found, now_ms)
                .map(|(component, instance)| Action::Stop(component, instance))
                .collect()
        } else {
            self.managed.plan(goal, &found, now_ms)
        }
    }

    /// The release adapter must verify the exact approved binary before
    /// returning its exclusive Child handle. If launch outcome is ambiguous,
    /// the slot is unknown and there is no automatic second attempt.
    pub fn start_owned(
        &mut self,
        component: Component,
        now_ms: u64,
        launch_verified: impl FnOnce(Component, Instance) -> io::Result<Child>,
    ) -> Result<Instance, Error> {
        if !self
            .plan(Goal::Run, now_ms)
            .contains(&Action::Start(component))
        {
            return Err(Error::NotAllowed);
        }
        let mut raw = [0; 16];
        getrandom::fill(&mut raw).map_err(|_| Error::RandomUnavailable)?;
        let run_id = NonZeroU128::new(u128::from_ne_bytes(raw)).ok_or(Error::RandomUnavailable)?;
        if self
            .slots
            .iter()
            .any(|slot| matches!(slot, Slot::Owned(owned) if owned.instance.run_id == run_id))
        {
            return Err(Error::RandomUnavailable);
        }
        let instance = Instance {
            digest: self.managed.digest(component).ok_or(Error::NotAllowed)?,
            run_id,
        };
        self.slots[component as usize] = Slot::Unknown;
        let child = launch_verified(component, instance).map_err(Error::ActionOutcomeUnknown)?;
        self.last_exit[component as usize] = None;
        self.slots[component as usize] = Slot::Owned(Box::new(Owned {
            child,
            instance,
            probe: None,
            probe_deadline: None,
            pending_probe_start: None,
            last_probe_ms: None,
            stop: StopState::NotRequested,
        }));
        Ok(instance)
    }

    /// Revoke a cached positive probe before starting a live refresh. The
    /// timestamp high-water mark is retained even while readiness is absent.
    pub fn invalidate_probe(
        &mut self,
        component: Component,
        instance: Instance,
    ) -> Result<(), Error> {
        if self.shutting_down {
            return Err(Error::NotAllowed);
        }
        let found = self.observe();
        if found[component as usize].process != Process::Owned(instance) {
            return Err(Error::StaleInstance);
        }
        let Slot::Owned(owned) = &mut self.slots[component as usize] else {
            return Err(Error::StaleInstance);
        };
        if owned.stop != StopState::NotRequested {
            return Err(Error::StaleInstance);
        }
        owned.probe = None;
        owned.pending_probe_start = None;
        self.clear_dependent_probes(component);
        Ok(())
    }

    /// Start a time-ordered refresh without letting an obsolete request
    /// erase newer readiness or begin another native exchange.
    pub(crate) fn begin_probe(
        &mut self,
        component: Component,
        instance: Instance,
        measured_at_ms: u64,
    ) -> Result<(), Error> {
        if measured_at_ms < self.clock_floor_ms {
            return Err(Error::StaleInstance);
        }
        if let Slot::Owned(owned) = &self.slots[component as usize] {
            if owned.last_probe_ms.is_some_and(|old| measured_at_ms <= old) {
                return Err(Error::StaleInstance);
            }
        }
        let observed = self.observe_at(measured_at_ms);
        if observed[component as usize].process != Process::Owned(instance) {
            return Err(Error::StaleInstance);
        }
        let state = self.managed.status(&observed, measured_at_ms);
        if Component::ALL.into_iter().any(|provider| {
            component.depends_on(provider) && state[provider as usize] != Status::Ready
        }) {
            self.advance_clock(measured_at_ms);
            return Err(Error::NotAllowed);
        }
        self.invalidate_probe(component, instance)?;
        if let Slot::Owned(owned) = &mut self.slots[component as usize] {
            owned.pending_probe_start = Some(Instant::now());
        }
        self.advance_clock(measured_at_ms);
        Ok(())
    }

    /// Install evidence only for the current invocation. The readiness policy
    /// separately checks its type, age and dependency state at disclosure.
    pub fn record_probe(&mut self, component: Component, probe: Probe) -> Result<(), Error> {
        self.install_probe(component, probe, None)
    }

    /// Independently cap how long positive evidence survives. Correct or
    /// regressed caller time cannot restore a probe after this cutoff.
    pub fn record_probe_until(
        &mut self,
        component: Component,
        probe: Probe,
        deadline: Instant,
    ) -> Result<(), Error> {
        self.install_probe(
            component,
            probe,
            Some(ProbeDeadline {
                monotonic: deadline,
                wall: None,
            }),
        )
    }

    /// Apply the exact upstream Auth end time and also its remaining lifetime
    /// on the steady clock, so adjusting either clock cannot extend it.
    pub(crate) fn record_authorized_probe_until(
        &mut self,
        component: Component,
        probe: Probe,
        valid_until: SystemTime,
        issuer_deadline: Instant,
    ) -> Result<(), Error> {
        let deadline = ProbeDeadline::for_authorization(
            Instant::now(),
            SystemTime::now(),
            valid_until,
            issuer_deadline,
        )
        .ok_or(Error::StaleInstance)?;
        self.install_probe(component, probe, Some(deadline))
    }

    fn install_probe(
        &mut self,
        component: Component,
        probe: Probe,
        deadline: Option<ProbeDeadline>,
    ) -> Result<(), Error> {
        if deadline.is_some_and(|deadline| deadline.expired(Instant::now(), SystemTime::now())) {
            return Err(Error::StaleInstance);
        }
        if self.shutting_down {
            return Err(Error::NotAllowed);
        }
        if probe.measured_at_ms < self.clock_floor_ms {
            return Err(Error::StaleInstance);
        }
        let mut found = self.observe();
        if found[component as usize].process != Process::Owned(probe.instance) {
            return Err(Error::StaleInstance);
        }
        let Slot::Owned(owned) = &mut self.slots[component as usize] else {
            return Err(Error::StaleInstance);
        };
        if owned.stop != StopState::NotRequested
            || owned
                .last_probe_ms
                .is_some_and(|old| old >= probe.measured_at_ms)
        {
            return Err(Error::StaleInstance);
        }
        let statuses = self.managed.status(&found, probe.measured_at_ms);
        if Component::ALL.into_iter().any(|provider| {
            component.depends_on(provider) && statuses[provider as usize] != Status::Ready
        }) {
            return Err(Error::NotAllowed);
        }
        let deadline = match owned.pending_probe_start.take() {
            Some(started) => {
                let fresh_until = started
                    .checked_add(Duration::from_millis(self.managed.max_probe_age_ms()))
                    .ok_or(Error::StaleInstance)?;
                let limit = ProbeDeadline {
                    monotonic: deadline
                        .map_or(fresh_until, |bound| bound.monotonic.min(fresh_until)),
                    wall: deadline.and_then(|bound| bound.wall),
                };
                if limit.expired(Instant::now(), SystemTime::now()) {
                    return Err(Error::StaleInstance);
                }
                Some(limit)
            }
            None => deadline,
        };
        self.clock_floor_ms = probe.measured_at_ms;
        owned.last_probe_ms = Some(probe.measured_at_ms);
        owned.probe = Some(probe);
        owned.probe_deadline = deadline;
        found[component as usize].probe = Some(probe);
        if self.managed.status(&found, probe.measured_at_ms)[component as usize] != Status::Ready {
            self.clear_dependent_probes(component);
        }
        Ok(())
    }

    /// Ask the component-specific adapter to stop, only after its dependents
    /// are confirmed stopped. It gets the owned child, not an external PID.
    /// No default signal or SIGKILL, and a request is not observed exit.
    pub fn request_stop(
        &mut self,
        component: Component,
        expected: Instance,
        now_ms: u64,
        shutdown: impl FnOnce(&mut Child) -> io::Result<()>,
    ) -> Result<(), Error> {
        if !self
            .plan(Goal::Stop, now_ms)
            .contains(&Action::Stop(component, expected))
        {
            return Err(Error::NotAllowed);
        }
        let Slot::Owned(owned) = &mut self.slots[component as usize] else {
            return Err(Error::StaleInstance);
        };
        if owned.stop != StopState::NotRequested || owned.instance != expected {
            return Err(Error::StaleInstance);
        }
        // Suppress readiness immediately. A lost shutdown response does not
        // permit another mutating shutdown request against this invocation.
        owned.stop = StopState::Unconfirmed;
        owned.probe = None;
        shutdown(&mut owned.child).map_err(Error::ActionOutcomeUnknown)?;
        owned.stop = StopState::Applied;
        Ok(())
    }

    /// The last actual reaped exit for this exact invocation, if any.
    /// An unconfirmed new launch does not erase the prior observed exit.
    /// Cleared on confirmed child ownership, not a durable audit record.
    pub fn observed_exit(
        &mut self,
        component: Component,
        expected: Instance,
    ) -> Option<ExitStatus> {
        self.observe();
        self.last_exit[component as usize]
            .filter(|(instance, _)| *instance == expected)
            .map(|(_, status)| status)
    }

    fn clear_dependent_probes(&mut self, provider: Component) {
        for consumer in Component::ALL {
            if consumer.depends_on(provider) {
                if let Slot::Owned(owned) = &mut self.slots[consumer as usize] {
                    owned.probe = None;
                }
            }
        }
    }

    fn advance_clock(&mut self, now_ms: u64) -> u64 {
        self.clock_floor_ms = self.clock_floor_ms.max(now_ms);
        self.clock_floor_ms
    }

    fn observe_at(&mut self, now_ms: u64) -> [Observation; 4] {
        let mut observed = self.observe();
        let statuses = self.managed.status(&observed, now_ms);
        for consumer in Component::ALL {
            let idx = consumer as usize;
            if statuses[idx] == Status::BlockedByDependency {
                if let Slot::Owned(owned) = &mut self.slots[idx] {
                    owned.probe = None;
                }
                observed[idx].probe = None;
            }
        }
        observed
    }

    fn observe(&mut self) -> [Observation; 4] {
        self.observe_with_clock(Instant::now())
    }

    fn observe_with_clock(&mut self, observed_at: Instant) -> [Observation; 4] {
        let wall = SystemTime::now();
        for component in Component::ALL {
            let expired = match &mut self.slots[component as usize] {
                Slot::Owned(owned)
                    if owned
                        .probe_deadline
                        .is_some_and(|deadline| deadline.expired(observed_at, wall)) =>
                {
                    owned.probe_deadline = None;
                    owned.probe.take().is_some()
                }
                _ => false,
            };
            if expired {
                self.clear_dependent_probes(component);
            }
        }
        let mut observed = std::array::from_fn(|idx| {
            let process = match &mut self.slots[idx] {
                Slot::Stopped => Process::Stopped,
                Slot::Unknown => Process::Unknown,
                Slot::Owned(owned) => match owned.child.try_wait() {
                    Ok(None) => Process::Owned(owned.instance),
                    Ok(Some(status)) => {
                        self.last_exit[idx] = Some((owned.instance, status));
                        self.slots[idx] = Slot::Stopped;
                        Process::Stopped
                    }
                    Err(_) => Process::Unknown,
                },
            };
            let probe = match (&self.slots[idx], process) {
                (Slot::Owned(owned), Process::Owned(_))
                    if owned.stop == StopState::NotRequested =>
                {
                    owned.probe
                }
                _ => None,
            };
            Observation { process, probe }
        });
        for provider in Component::ALL {
            if !matches!(observed[provider as usize].process, Process::Owned(_)) {
                self.clear_dependent_probes(provider);
                for consumer in Component::ALL {
                    if consumer.depends_on(provider) {
                        observed[consumer as usize].probe = None;
                    }
                }
            }
        }
        observed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::managed::Evidence;
    use std::{
        io::Read,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    fn managed() -> Managed {
        Managed::new([[1; 32], [2; 32], [3; 32], [4; 32]], 60).unwrap()
    }
    fn fixture() -> io::Result<Child> {
        Command::new(std::env::current_exe()?)
            .args(["--exact", "supervisor::tests::pipe_child"])
            .env("HORIZON_OWNED_CHILD_FIXTURE", "yes")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }
    fn close_pipe(child: &mut Child) -> io::Result<()> {
        drop(child.stdin.take());
        Ok(())
    }

    #[test]
    fn pipe_child() {
        if std::env::var("HORIZON_OWNED_CHILD_FIXTURE").as_deref() == Ok("yes") {
            // Child waits for an explicit close or its parent's exit.
            io::stdin().read_to_end(&mut Vec::new()).unwrap();
        }
    }

    #[test]
    fn authorization_deadline_uses_the_earlier_clock() {
        let now = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(20);
        let remaining = Duration::from_millis(60);
        let validity = wall + remaining;
        let deadline =
            ProbeDeadline::for_authorization(now, wall, validity, now + remaining).unwrap();
        assert!(!deadline.expired(now, wall));
        assert!(deadline.expired(now, validity));
        assert!(deadline.expired(now + remaining, wall - Duration::from_secs(1)));
        assert!(
            ProbeDeadline::for_authorization(now, validity, validity, now + remaining).is_none()
        );
        let issuer_deadline = now + Duration::from_millis(10);
        let shortened = ProbeDeadline::for_authorization(
            now,
            wall - Duration::from_secs(1),
            validity,
            issuer_deadline,
        )
        .unwrap();
        assert!(!shortened.expired(now, wall));
        assert!(shortened.expired(issuer_deadline, wall));
    }

    #[test]
    fn unknown_relaunch_preserves_prior_observed_exit_without_adopting_a_child() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let old = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        let Slot::Owned(owned) = &mut s.slots[0] else {
            panic!("lost fixture")
        };
        close_pipe(&mut owned.child).unwrap();
        assert!(owned.child.wait().unwrap().success());
        assert!(s.observed_exit(Component::Ssdb, old).unwrap().success());
        let result = s.start_owned(Component::Ssdb, 11, |_, _| {
            Err(io::Error::other("launch unknown"))
        });
        assert!(matches!(result, Err(Error::ActionOutcomeUnknown(_))));
        let current = s.inspect(12)[0];
        assert_eq!(current.status, Status::UnknownProcess);
        assert_eq!(current.process, Process::Unknown);
        assert_eq!(current.last_observed_exit.unwrap().0, old);
        assert!(current.last_observed_exit.unwrap().1.success());
        assert!(s.observed_exit(Component::Ssdb, old).unwrap().success());
        assert!(s.plan(Goal::Run, 13).is_empty());
    }

    #[test]
    fn a_slow_probe_cannot_publish_fresh_readiness_after_its_budget() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let ssdb = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        s.begin_probe(Component::Ssdb, ssdb, 11).unwrap();
        let Slot::Owned(owned) = &mut s.slots[0] else {
            panic!("lost fixture")
        };
        owned.pending_probe_start = Some(Instant::now() - Duration::from_secs(1));
        assert!(matches!(
            s.record_probe(
                Component::Ssdb,
                Probe {
                    instance: ssdb,
                    measured_at_ms: 11,
                    evidence: Evidence::Ssdb {
                        native_round_trip: true
                    },
                }
            ),
            Err(Error::StaleInstance)
        ));
        assert_eq!(s.status(11)[0], Status::AwaitingFreshProbe);
        let Slot::Owned(owned) = &mut s.slots[0] else {
            panic!("lost fixture")
        };
        close_pipe(&mut owned.child).unwrap();
        assert!(owned.child.wait().unwrap().success());
    }

    #[test]
    fn auth_refresh_will_not_use_credentials_when_provider_is_stale() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let ssdb = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        s.record_probe(
            Component::Ssdb,
            Probe {
                instance: ssdb,
                measured_at_ms: 11,
                evidence: Evidence::Ssdb {
                    native_round_trip: true,
                },
            },
        )
        .unwrap();
        let auth = s
            .start_owned(Component::Auth, 12, |_, _| fixture())
            .unwrap();
        s.begin_probe(Component::Auth, auth, 13).unwrap();
        assert!(matches!(
            s.begin_probe(Component::Auth, auth, 72),
            Err(Error::NotAllowed)
        ));
        assert_eq!(s.status(12)[1], Status::BlockedByDependency);
        for slot in &mut s.slots[..2] {
            let Slot::Owned(owned) = slot else {
                panic!("lost fixture")
            };
            close_pipe(&mut owned.child).unwrap();
            assert!(owned.child.wait().unwrap().success());
        }
    }

    #[test]
    fn obsolete_refresh_cannot_erase_newer_probe() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let ssdb = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        s.record_probe(
            Component::Ssdb,
            Probe {
                instance: ssdb,
                measured_at_ms: 15,
                evidence: Evidence::Ssdb {
                    native_round_trip: true,
                },
            },
        )
        .unwrap();
        for time in [13, 15] {
            assert!(matches!(
                s.begin_probe(Component::Ssdb, ssdb, time),
                Err(Error::StaleInstance)
            ));
            assert_eq!(s.status(15)[0], Status::Ready);
        }
        s.begin_probe(Component::Ssdb, ssdb, 17).unwrap();
        assert_eq!(s.status(17)[0], Status::AwaitingFreshProbe);
        assert!(matches!(
            s.begin_probe(Component::Ssdb, ssdb, 16),
            Err(Error::StaleInstance)
        ));
        let Slot::Owned(owned) = &mut s.slots[0] else {
            panic!("lost fixture")
        };
        close_pipe(&mut owned.child).unwrap();
        assert!(owned.child.wait().unwrap().success());
    }

    #[test]
    fn independent_deadline_latches_readiness_expiry() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let ssdb = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        let probe = Probe {
            instance: ssdb,
            measured_at_ms: 11,
            evidence: Evidence::Ssdb {
                native_round_trip: true,
            },
        };
        let now = Instant::now();
        assert!(matches!(
            s.record_probe_until(Component::Ssdb, probe, now),
            Err(Error::StaleInstance)
        ));
        let deadline = now + Duration::from_secs(20);
        s.record_probe_until(Component::Ssdb, probe, deadline)
            .unwrap();
        assert_eq!(s.status(11)[0], Status::Ready);
        assert!(s.observe_with_clock(deadline)[0].probe.is_none());
        assert!(s.observe_with_clock(now)[0].probe.is_none());
        assert_eq!(s.status(11)[0], Status::AwaitingFreshProbe);
        let Slot::Owned(owned) = &mut s.slots[0] else {
            panic!("lost fixture")
        };
        close_pipe(&mut owned.child).unwrap();
        assert!(owned.child.wait().unwrap().success());
    }

    #[test]
    fn real_owned_children_start_and_stop_in_dependency_order() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        assert!(matches!(
            s.start_owned(Component::Auth, 10, |_, _| panic!("must not spawn")),
            Err(Error::NotAllowed)
        ));
        let db = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        s.record_probe(
            Component::Ssdb,
            Probe {
                instance: db,
                measured_at_ms: 10,
                evidence: Evidence::Ssdb {
                    native_round_trip: true,
                },
            },
        )
        .unwrap();
        let auth = s
            .start_owned(Component::Auth, 10, |_, _| fixture())
            .unwrap();
        assert_ne!(db.run_id, auth.run_id);
        assert!(matches!(
            s.request_stop(Component::Ssdb, db, 11, |_| panic!("must not signal")),
            Err(Error::NotAllowed)
        ));
        assert!(matches!(
            s.request_stop(Component::Auth, db, 11, |_| panic!("wrong invocation")),
            Err(Error::NotAllowed)
        ));
        s.request_stop(Component::Auth, auth, 11, close_pipe)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while s.status(11)[Component::Auth as usize] != Status::Stopped {
            assert!(Instant::now() < deadline, "fixture child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
        s.request_stop(Component::Ssdb, db, 11, close_pipe).unwrap();
        while s.status(11)[Component::Ssdb as usize] != Status::Stopped {
            assert!(Instant::now() < deadline, "fixture child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
        let restarted = s
            .start_owned(Component::Ssdb, 12, |_, _| fixture())
            .unwrap();
        assert!(matches!(
            s.record_probe(
                Component::Ssdb,
                Probe {
                    instance: db,
                    measured_at_ms: 12,
                    evidence: Evidence::Ssdb {
                        native_round_trip: true
                    }
                }
            ),
            Err(Error::StaleInstance)
        ));
        s.request_stop(Component::Ssdb, restarted, 12, close_pipe)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while s.status(12)[Component::Ssdb as usize] != Status::Stopped {
            assert!(Instant::now() < deadline, "fixture child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn positive(
        supervisor: &mut Supervisor,
        component: Component,
        instance: Instance,
        measured_at_ms: u64,
    ) -> Result<(), Error> {
        let evidence = match component {
            Component::Ssdb => Evidence::Ssdb {
                native_round_trip: true,
            },
            Component::Auth => Evidence::Auth {
                bootstrapped: true,
                normal: true,
                native_store_round_trip: true,
            },
            _ => panic!("fixture owns SSDB and Auth roles only"),
        };
        supervisor.record_probe(
            component,
            Probe {
                instance,
                measured_at_ms,
                evidence,
            },
        )
    }

    fn until_reaped(supervisor: &mut Supervisor, component: Component, instance: Instance) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor.observed_exit(component, instance).is_none() {
            assert!(Instant::now() < deadline, "owned fixture did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn backward_poll_and_delayed_probe_cannot_restore_expired_readiness() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let ssdb = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        positive(&mut s, Component::Ssdb, ssdb, 10).unwrap();
        assert_eq!(s.status(10)[0], Status::Ready);
        assert_eq!(s.status(1000)[0], Status::AwaitingFreshProbe);
        assert_eq!(s.status(11)[0], Status::AwaitingFreshProbe);
        assert!(s.plan(Goal::Run, 11).is_empty());
        assert!(matches!(
            positive(&mut s, Component::Ssdb, ssdb, 12),
            Err(Error::StaleInstance)
        ));
        positive(&mut s, Component::Ssdb, ssdb, 1000).unwrap();
        assert_eq!(s.status(1000)[0], Status::Ready);
        s.request_stop(Component::Ssdb, ssdb, 1000, close_pipe)
            .unwrap();
        until_reaped(&mut s, Component::Ssdb, ssdb);
    }

    #[test]
    fn unconfirmed_stop_is_observable_until_actual_exit() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        let ssdb = s
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        s.begin_shutdown();
        let mut stdin = None;
        assert!(matches!(
            s.request_stop(Component::Ssdb, ssdb, 11, |child| {
                stdin = child.stdin.take();
                Err(io::Error::other("fixture lost stop reply"))
            }),
            Err(Error::ActionOutcomeUnknown(_))
        ));
        assert!(stdin.is_some());
        assert_eq!(
            s.shutdown_progress(12),
            ShutdownProgress::UnconfirmedStop(Component::Ssdb, ssdb)
        );
        assert!(s.plan(Goal::Stop, 12).is_empty());
        drop(stdin);
        until_reaped(&mut s, Component::Ssdb, ssdb);
        assert_eq!(s.shutdown_progress(13), ShutdownProgress::Complete);
    }

    #[test]
    fn shutdown_latch_waits_for_real_exits_and_refuses_relaunch() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        assert_eq!(
            supervisor.shutdown_progress(10),
            ShutdownProgress::NotRequested
        );
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        positive(&mut supervisor, Component::Ssdb, db, 10).unwrap();
        let auth = supervisor
            .start_owned(Component::Auth, 10, |_, _| fixture())
            .unwrap();
        positive(&mut supervisor, Component::Auth, auth, 10).unwrap();
        supervisor.begin_shutdown();
        assert_ne!(
            supervisor.status(10)[Component::Ssdb as usize],
            Status::Ready
        );
        assert!(matches!(
            positive(&mut supervisor, Component::Ssdb, db, 11),
            Err(Error::NotAllowed)
        ));
        assert!(matches!(
            supervisor.invalidate_probe(Component::Auth, auth),
            Err(Error::NotAllowed)
        ));
        assert_eq!(
            supervisor.shutdown_progress(11),
            ShutdownProgress::StopEligible(Component::Auth, auth)
        );
        assert!(matches!(
            supervisor.request_stop(Component::Ssdb, db, 11, |_| panic!("Auth is still running")),
            Err(Error::NotAllowed)
        ));
        supervisor
            .request_stop(Component::Auth, auth, 11, |_| Ok(()))
            .unwrap();
        supervisor.begin_shutdown();
        assert_eq!(
            supervisor.shutdown_progress(11),
            ShutdownProgress::WaitingForExit
        );
        assert!(matches!(
            supervisor.request_stop(Component::Auth, auth, 12, |_| panic!("duplicate stop")),
            Err(Error::NotAllowed)
        ));
        let Slot::Owned(auth_child) = &mut supervisor.slots[Component::Auth as usize] else {
            panic!("owned Auth child missing");
        };
        close_pipe(&mut auth_child.child).unwrap();
        until_reaped(&mut supervisor, Component::Auth, auth);
        assert!(supervisor.plan(Goal::Run, 12).is_empty());
        assert!(matches!(
            supervisor.start_owned(Component::Auth, 12, |_, _| panic!("must not reopen Auth")),
            Err(Error::NotAllowed)
        ));
        assert_eq!(
            supervisor.shutdown_progress(12),
            ShutdownProgress::StopEligible(Component::Ssdb, db)
        );
        supervisor
            .request_stop(Component::Ssdb, db, 12, close_pipe)
            .unwrap();
        until_reaped(&mut supervisor, Component::Ssdb, db);
        assert_eq!(supervisor.shutdown_progress(13), ShutdownProgress::Complete);
        assert!(matches!(
            supervisor.start_owned(Component::Ssdb, 14, |_, _| panic!("must not reopen SSDB")),
            Err(Error::NotAllowed)
        ));
    }

    #[test]
    fn shutdown_does_not_treat_an_ambiguous_launch_as_no_process() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        assert!(matches!(
            supervisor.start_owned(Component::Ssdb, 1, |_, _| Err(io::Error::other(
                "ambiguous"
            ))),
            Err(Error::ActionOutcomeUnknown(_))
        ));
        supervisor.begin_shutdown();
        assert_eq!(
            supervisor.shutdown_progress(2),
            ShutdownProgress::UnresolvedProcess(Component::Ssdb)
        );
        assert!(supervisor.plan(Goal::Stop, 2).is_empty());
        assert!(supervisor.plan(Goal::Run, 2).is_empty());
    }

    #[test]
    fn provider_exit_requires_dependent_reap_before_replacement() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        positive(&mut supervisor, Component::Ssdb, db, 10).unwrap();
        let auth = supervisor
            .start_owned(Component::Auth, 10, |_, _| fixture())
            .unwrap();
        positive(&mut supervisor, Component::Auth, auth, 10).unwrap();

        let Slot::Owned(child) = &mut supervisor.slots[Component::Ssdb as usize] else {
            panic!("fixture child missing");
        };
        close_pipe(&mut child.child).unwrap(); // unsolicited provider exit
        until_reaped(&mut supervisor, Component::Ssdb, db);
        assert_eq!(supervisor.status(11)[1], Status::BlockedByDependency);
        assert!(matches!(
            supervisor.start_owned(Component::Ssdb, 11, |_, _| panic!("replacement must wait")),
            Err(Error::NotAllowed)
        ));
        supervisor
            .request_stop(Component::Auth, auth, 11, close_pipe)
            .unwrap();
        until_reaped(&mut supervisor, Component::Auth, auth);
        let replacement = supervisor
            .start_owned(Component::Ssdb, 12, |_, _| fixture())
            .unwrap();
        assert_ne!(replacement, db);
        assert_eq!(supervisor.status(12)[0], Status::AwaitingFreshProbe);
        supervisor
            .request_stop(Component::Ssdb, replacement, 12, close_pipe)
            .unwrap();
        until_reaped(&mut supervisor, Component::Ssdb, replacement);
    }

    #[test]
    fn dependency_refresh_cannot_resurrect_an_old_dependent_probe() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        positive(&mut supervisor, Component::Ssdb, db, 10).unwrap();
        let auth = supervisor
            .start_owned(Component::Auth, 10, |_, _| fixture())
            .unwrap();
        positive(&mut supervisor, Component::Auth, auth, 10).unwrap();

        supervisor.invalidate_probe(Component::Ssdb, db).unwrap();
        assert!(matches!(
            positive(&mut supervisor, Component::Auth, auth, 11),
            Err(Error::NotAllowed)
        ));
        positive(&mut supervisor, Component::Ssdb, db, 11).unwrap();
        assert_eq!(supervisor.status(11)[1], Status::AwaitingFreshProbe);
        assert!(matches!(
            positive(&mut supervisor, Component::Auth, auth, 10),
            Err(Error::StaleInstance)
        ));
        positive(&mut supervisor, Component::Auth, auth, 12).unwrap();
        assert_eq!(supervisor.status(12)[1], Status::Ready);

        // Auth remains within age at 72, but SSDB has expired after 71.
        assert_eq!(supervisor.status(72)[1], Status::BlockedByDependency);
        positive(&mut supervisor, Component::Ssdb, db, 72).unwrap();
        assert_eq!(supervisor.status(72)[1], Status::AwaitingFreshProbe);

        supervisor
            .request_stop(Component::Auth, auth, 72, close_pipe)
            .unwrap();
        until_reaped(&mut supervisor, Component::Auth, auth);
        supervisor
            .request_stop(Component::Ssdb, db, 72, close_pipe)
            .unwrap();
        until_reaped(&mut supervisor, Component::Ssdb, db);
    }

    #[test]
    fn ambiguous_shutdown_is_not_resent_and_immediately_revokes_ready_status() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        let evidence = Evidence::Ssdb {
            native_round_trip: true,
        };
        supervisor
            .record_probe(
                Component::Ssdb,
                Probe {
                    instance: db,
                    measured_at_ms: 10,
                    evidence,
                },
            )
            .unwrap();
        assert!(matches!(
            supervisor.record_probe(
                Component::Ssdb,
                Probe {
                    instance: db,
                    measured_at_ms: 9,
                    evidence
                }
            ),
            Err(Error::StaleInstance)
        ));
        let reply = supervisor.request_stop(Component::Ssdb, db, 11, |child| {
            close_pipe(child)?;
            Err(io::Error::other("lost shutdown response"))
        });
        assert!(matches!(reply, Err(Error::ActionOutcomeUnknown(_))));
        assert_ne!(
            supervisor.status(11)[Component::Ssdb as usize],
            Status::Ready
        );
        assert!(supervisor
            .request_stop(Component::Ssdb, db, 11, |_| panic!("must not resend"))
            .is_err());
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor.status(11)[Component::Ssdb as usize] != Status::Stopped {
            assert!(Instant::now() < deadline, "fixture child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn unconfirmed_stop_is_not_reoffered_while_dependents_remain() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        supervisor
            .record_probe(
                Component::Ssdb,
                Probe {
                    instance: db,
                    measured_at_ms: 10,
                    evidence: Evidence::Ssdb {
                        native_round_trip: true,
                    },
                },
            )
            .unwrap();
        let auth = supervisor
            .start_owned(Component::Auth, 10, |_, _| fixture())
            .unwrap();
        // Refuse to act on the request; the independently tracked child stays alive.
        let denied = supervisor.request_stop(Component::Auth, auth, 11, |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture denied",
            ))
        });
        assert!(matches!(denied, Err(Error::ActionOutcomeUnknown(_))));
        assert!(supervisor.plan(Goal::Stop, 11).is_empty());
        assert!(supervisor.observed_exit(Component::Auth, auth).is_none());
        let Slot::Owned(child) = &mut supervisor.slots[Component::Auth as usize] else {
            panic!("fixture child should remain tracked");
        };
        close_pipe(&mut child.child).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor.observed_exit(Component::Auth, auth).is_none() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        supervisor
            .request_stop(Component::Ssdb, db, 11, close_pipe)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor.observed_exit(Component::Ssdb, db).is_none() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_terminates_owned_auth_and_observation_fences_database_stop() {
        use std::os::unix::process::ExitStatusExt;
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        supervisor
            .record_probe(
                Component::Ssdb,
                Probe {
                    instance: db,
                    measured_at_ms: 10,
                    evidence: Evidence::Ssdb {
                        native_round_trip: true,
                    },
                },
            )
            .unwrap();
        let auth = supervisor
            .start_owned(Component::Auth, 10, |_, _| fixture())
            .unwrap();
        assert!(supervisor.observed_exit(Component::Auth, auth).is_none());
        assert!(!supervisor
            .plan(Goal::Stop, 10)
            .contains(&Action::Stop(Component::Ssdb, db)));
        assert!(supervisor
            .request_stop(Component::Auth, db, 11, |_| panic!("wrong child"))
            .is_err());
        supervisor
            .request_stop(
                Component::Auth,
                auth,
                11,
                crate::components::terminate_owned,
            )
            .unwrap();
        assert!(supervisor
            .request_stop(Component::Auth, auth, 11, |_| panic!("repeated request"))
            .is_err());
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(status) = supervisor.observed_exit(Component::Auth, auth) {
                break status;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(
            status.signal(),
            Some(rustix::process::Signal::TERM.as_raw())
        );
        assert!(!status.success());
        assert!(supervisor.observed_exit(Component::Auth, db).is_none());
        assert!(supervisor
            .plan(Goal::Stop, 11)
            .contains(&Action::Stop(Component::Ssdb, db)));
        let replacement = supervisor
            .start_owned(Component::Auth, 11, |_, _| fixture())
            .unwrap();
        assert_ne!(replacement, auth);
        assert!(supervisor.observed_exit(Component::Auth, auth).is_none());
        supervisor
            .request_stop(Component::Auth, replacement, 11, close_pipe)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor
            .observed_exit(Component::Auth, replacement)
            .is_none()
        {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        supervisor
            .request_stop(Component::Ssdb, db, 11, close_pipe)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor.observed_exit(Component::Ssdb, db).is_none() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn invalidating_health_does_not_reopen_the_timestamp_fence() {
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed());
        let db = supervisor
            .start_owned(Component::Ssdb, 10, |_, _| fixture())
            .unwrap();
        let evidence = Evidence::Ssdb {
            native_round_trip: true,
        };
        let first = Probe {
            instance: db,
            measured_at_ms: 10,
            evidence,
        };
        supervisor.record_probe(Component::Ssdb, first).unwrap();
        assert_eq!(
            supervisor.status(10)[Component::Ssdb as usize],
            Status::Ready
        );
        supervisor.invalidate_probe(Component::Ssdb, db).unwrap();
        assert_eq!(
            supervisor.status(10)[Component::Ssdb as usize],
            Status::AwaitingFreshProbe
        );
        assert!(matches!(
            supervisor.record_probe(Component::Ssdb, first),
            Err(Error::StaleInstance)
        ));
        supervisor
            .record_probe(
                Component::Ssdb,
                Probe {
                    measured_at_ms: 11,
                    ..first
                },
            )
            .unwrap();
        supervisor
            .request_stop(Component::Ssdb, db, 11, close_pipe)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while supervisor.status(11)[Component::Ssdb as usize] != Status::Stopped {
            assert!(Instant::now() < deadline, "fixture child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn ambiguous_launch_does_not_retry_or_assume_the_slot_empty() {
        let mut s = Supervisor::for_confirmed_empty_scope(managed());
        assert!(matches!(
            s.start_owned(Component::Ssdb, 10, |_, _| Err(io::Error::other(
                "uncertain"
            ))),
            Err(Error::ActionOutcomeUnknown(_))
        ));
        assert_eq!(
            s.status(10)[Component::Ssdb as usize],
            Status::UnknownProcess
        );
        assert!(s.plan(Goal::Run, 10).is_empty());
        assert!(s.plan(Goal::Stop, 10).is_empty());
    }
}
