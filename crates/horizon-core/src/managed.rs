//! Central's local managed-deployment policy. This module makes decisions;
//! an operator-owned Rust supervisor must collect probes and enact them.
use std::num::NonZeroU128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Component {
    Ssdb,
    Auth,
    Sentinel,
    Horizon,
}

impl Component {
    pub const ALL: [Self; 4] = [Self::Ssdb, Self::Auth, Self::Sentinel, Self::Horizon];

    fn dependencies(self) -> &'static [Self] {
        match self {
            Self::Ssdb => &[],
            Self::Auth | Self::Sentinel => &[Self::Ssdb],
            Self::Horizon => &[Self::Ssdb, Self::Auth, Self::Sentinel],
        }
    }

    /// True when readiness or safe start/stop ordering requires this provider.
    pub fn depends_on(self, provider: Self) -> bool {
        self.dependencies().contains(&provider)
    }
}

/// Package digest and distinct invocation identity. The supervisor assigns
/// a fresh unpredictable run ID on every start, including after restarts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Instance {
    pub digest: [u8; 32],
    pub run_id: NonZeroU128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Process {
    Stopped,
    Owned(Instance),
    /// Neither known absent nor a process confirmed to be ours.
    Unknown,
}

/// Results from trusted probes, not HTTP fields copied from a client request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    Ssdb {
        native_round_trip: bool,
    },
    Auth {
        bootstrapped: bool,
        normal: bool,
        native_store_round_trip: bool,
    },
    Sentinel {
        verified_collector_frame: bool,
        native_receipt_round_trip: bool,
    },
    Horizon {
        checked_authorized_read: bool,
        cross_scope_denied: bool,
    },
    /// Version, PID, posture exit code and HTTP liveness are non-readiness signals.
    Diagnostic,
}

impl Evidence {
    fn ready(self, component: Component) -> bool {
        matches!(
            (component, self),
            (
                Component::Ssdb,
                Self::Ssdb {
                    native_round_trip: true
                }
            ) | (
                Component::Auth,
                Self::Auth {
                    bootstrapped: true,
                    normal: true,
                    native_store_round_trip: true
                }
            ) | (
                Component::Sentinel,
                Self::Sentinel {
                    verified_collector_frame: true,
                    native_receipt_round_trip: true
                }
            ) | (
                Component::Horizon,
                Self::Horizon {
                    checked_authorized_read: true,
                    cross_scope_denied: true
                }
            )
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Probe {
    pub instance: Instance,
    /// Supervisor monotonic time since boot. Do not restore probes across boots.
    pub measured_at_ms: u64,
    pub evidence: Evidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub process: Process,
    pub probe: Option<Probe>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    NotConfigured,
    Stopped,
    UnknownProcess,
    WrongBuild,
    AwaitingFreshProbe,
    NotReady,
    BlockedByDependency,
    Ready,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Start(Component),
    Stop(Component, Instance),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Goal {
    Run,
    Stop,
}

pub struct Managed {
    digests: [Option<[u8; 32]>; 4],
    max_probe_age_ms: u64,
}

impl Managed {
    /// Package digests must come from an already verified release manifest.
    /// This constructor does not verify signatures, launch, or take custody.
    pub fn new(digests: [[u8; 32]; 4], max_probe_age_ms: u64) -> Option<Self> {
        Self::scoped(digests.map(Some), max_probe_age_ms)
    }

    /// The current Central signed package envelope covers only SSDB and Auth.
    /// Sentinel and Horizon cannot be started from this policy.
    pub fn for_ssdb_auth(ssdb: [u8; 32], auth: [u8; 32], max_probe_age_ms: u64) -> Option<Self> {
        Self::scoped([Some(ssdb), Some(auth), None, None], max_probe_age_ms)
    }

    fn scoped(digests: [Option<[u8; 32]>; 4], max_probe_age_ms: u64) -> Option<Self> {
        if !(1..=60_000).contains(&max_probe_age_ms) || digests.contains(&Some([0; 32])) {
            return None;
        }
        Some(Self {
            digests,
            max_probe_age_ms,
        })
    }

    /// Maximum age of readiness evidence measured from the start of its probe.
    pub fn max_probe_age_ms(&self) -> u64 {
        self.max_probe_age_ms
    }

    pub fn digest(&self, component: Component) -> Option<[u8; 32]> {
        self.digests[component as usize]
    }

    pub fn status(&self, observations: &[Observation; 4], now_ms: u64) -> [Status; 4] {
        let mut states = [Status::Stopped; 4];
        for c in Component::ALL {
            let slot = observations[c as usize];
            states[c as usize] = match slot.process {
                Process::Stopped if self.digest(c).is_none() => Status::NotConfigured,
                Process::Stopped => Status::Stopped,
                Process::Unknown => Status::UnknownProcess,
                Process::Owned(instance) if Some(instance.digest) != self.digest(c) => {
                    Status::WrongBuild
                }
                Process::Owned(instance) => {
                    if c.dependencies()
                        .iter()
                        .any(|d| states[*d as usize] != Status::Ready)
                    {
                        Status::BlockedByDependency
                    } else if let Some(probe) = slot.probe.filter(|p| {
                        p.instance == instance
                            && now_ms
                                .checked_sub(p.measured_at_ms)
                                .is_some_and(|age| age <= self.max_probe_age_ms)
                    }) {
                        if probe.evidence.ready(c) {
                            Status::Ready
                        } else {
                            Status::NotReady
                        }
                    } else {
                        Status::AwaitingFreshProbe
                    }
                }
            };
        }
        states
    }

    /// Never automatically replace an occupied, failing or unexpected binary.
    /// Stop only known owned processes, and only after all dependent processes
    /// are confirmed stopped. The supervisor must reverify the invocation
    /// behind every Stop to prevent PID/instance reuse.
    pub fn plan(&self, goal: Goal, observations: &[Observation; 4], now_ms: u64) -> Vec<Action> {
        let mut result = Vec::new();
        match goal {
            Goal::Run => {
                let states = self.status(observations, now_ms);
                for c in Component::ALL {
                    if states[c as usize] == Status::Stopped
                        && self.dependents_stopped(c, observations)
                        && c.dependencies()
                            .iter()
                            .all(|d| states[*d as usize] == Status::Ready)
                    {
                        result.push(Action::Start(c));
                    }
                }
            }
            Goal::Stop => {
                for c in Component::ALL.into_iter().rev() {
                    let Process::Owned(instance) = observations[c as usize].process else {
                        continue;
                    };
                    if self.dependents_stopped(c, observations) {
                        result.push(Action::Stop(c, instance));
                    }
                }
            }
        }
        result
    }

    fn dependents_stopped(&self, provider: Component, observations: &[Observation; 4]) -> bool {
        // A surviving or unaccounted-for consumer may retain old dependencies
        // and credentials. Do not issue a replacement beneath it.
        Component::ALL
            .into_iter()
            .filter(|consumer| consumer.depends_on(provider))
            .all(|consumer| observations[consumer as usize].process == Process::Stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const STOP: Observation = Observation {
        process: Process::Stopped,
        probe: None,
    };
    fn managed() -> Managed {
        Managed::new([[1; 32], [2; 32], [3; 32], [4; 32]], 100).unwrap()
    }
    fn healthy(c: Component) -> Observation {
        let i = Instance {
            digest: [c as u8 + 1; 32],
            run_id: NonZeroU128::MIN,
        };
        let evidence = match c {
            Component::Ssdb => Evidence::Ssdb {
                native_round_trip: true,
            },
            Component::Auth => Evidence::Auth {
                bootstrapped: true,
                normal: true,
                native_store_round_trip: true,
            },
            Component::Sentinel => Evidence::Sentinel {
                verified_collector_frame: true,
                native_receipt_round_trip: true,
            },
            Component::Horizon => Evidence::Horizon {
                checked_authorized_read: true,
                cross_scope_denied: true,
            },
        };
        Observation {
            process: Process::Owned(i),
            probe: Some(Probe {
                instance: i,
                measured_at_ms: 10,
                evidence,
            }),
        }
    }

    #[test]
    fn readiness_gates_dependency_order_and_can_launch_siblings() {
        let m = managed();
        let mut s = [STOP; 4];
        assert_eq!(m.plan(Goal::Run, &s, 10), [Action::Start(Component::Ssdb)]);
        s[0] = healthy(Component::Ssdb);
        assert_eq!(
            m.plan(Goal::Run, &s, 10),
            [
                Action::Start(Component::Auth),
                Action::Start(Component::Sentinel)
            ]
        );
        s[1] = healthy(Component::Auth);
        s[2] = healthy(Component::Sentinel);
        assert_eq!(
            m.plan(Goal::Run, &s, 10),
            [Action::Start(Component::Horizon)]
        );
        s[3] = healthy(Component::Horizon);
        assert_eq!(m.status(&s, 10), [Status::Ready; 4]);
    }

    #[test]
    fn partial_bundle_never_starts_unconfigured_components() {
        let m = Managed::for_ssdb_auth([1; 32], [2; 32], 100).unwrap();
        let observations = [healthy(Component::Ssdb), STOP, STOP, STOP];
        assert_eq!(
            m.status(&observations, 10),
            [
                Status::Ready,
                Status::Stopped,
                Status::NotConfigured,
                Status::NotConfigured
            ]
        );
        assert_eq!(
            m.plan(Goal::Run, &observations, 10),
            [Action::Start(Component::Auth)]
        );
        let mut observations = [
            healthy(Component::Ssdb),
            healthy(Component::Auth),
            STOP,
            STOP,
        ];
        assert!(m.plan(Goal::Run, &observations, 10).is_empty());
        observations[Component::Sentinel as usize].process = Process::Unknown;
        assert_eq!(m.status(&observations, 10)[2], Status::UnknownProcess);
        let auth = match observations[1].process {
            Process::Owned(instance) => instance,
            _ => panic!("expected owned Auth"),
        };
        assert_eq!(
            m.plan(Goal::Stop, &observations, 10),
            [Action::Stop(Component::Auth, auth)]
        );
        observations[1] = STOP;
        assert!(m.plan(Goal::Stop, &observations, 10).is_empty());
    }

    #[test]
    fn sentinel_diagnostic_and_auth_without_live_native_store_do_not_enable_horizon() {
        let m = managed();
        let mut s = Component::ALL.map(healthy);
        s[2].probe.as_mut().unwrap().evidence = Evidence::Diagnostic;
        assert_eq!(
            m.status(&s, 10)[2..],
            [Status::NotReady, Status::BlockedByDependency]
        );
        s[2] = healthy(Component::Sentinel);
        s[1].probe.as_mut().unwrap().evidence = Evidence::Auth {
            bootstrapped: true,
            normal: true,
            native_store_round_trip: false,
        };
        assert_eq!(m.status(&s, 10)[1], Status::NotReady);
        assert_eq!(m.status(&s, 10)[3], Status::BlockedByDependency);
    }

    #[test]
    fn never_reuse_probe_across_restarts_clock_rewind_or_wrong_build() {
        let m = managed();
        let mut s = Component::ALL.map(healthy);
        assert_eq!(m.status(&s, 110), [Status::Ready; 4]);
        for now in [9, 111] {
            assert_eq!(m.status(&s, now)[0], Status::AwaitingFreshProbe);
        }
        let Process::Owned(mut new) = s[0].process else {
            panic!("fixture")
        };
        new.run_id = NonZeroU128::new(2).unwrap();
        s[0].process = Process::Owned(new);
        assert_eq!(m.status(&s, 10)[0], Status::AwaitingFreshProbe);
        new.digest = [9; 32];
        s[0].process = Process::Owned(new);
        assert_eq!(m.status(&s, 10)[0], Status::WrongBuild);
        assert!(m.plan(Goal::Run, &s, 10).is_empty());
    }

    #[test]
    fn replacement_waits_for_owned_and_unknown_dependents() {
        let m = managed();
        let mut observed = [STOP; 4];
        observed[Component::Auth as usize] = healthy(Component::Auth);
        assert!(m.plan(Goal::Run, &observed, 10).is_empty());
        observed[Component::Auth as usize] = STOP;
        observed[Component::Horizon as usize].process = Process::Unknown;
        assert!(m.plan(Goal::Run, &observed, 10).is_empty());
        observed[Component::Horizon as usize] = STOP;
        assert_eq!(
            m.plan(Goal::Run, &observed, 10),
            [Action::Start(Component::Ssdb)]
        );
    }

    #[test]
    fn stop_plan_never_signals_unknown_or_skips_running_dependents() {
        let m = managed();
        let mut s = Component::ALL.map(healthy);
        let Process::Owned(core) = s[3].process else {
            panic!("fixture")
        };
        assert_eq!(
            m.plan(Goal::Stop, &s, 10),
            [Action::Stop(Component::Horizon, core)]
        );
        s[3].process = Process::Unknown;
        assert!(m.plan(Goal::Stop, &s, 10).is_empty());
        s[3] = STOP;
        let Process::Owned(auth) = s[1].process else {
            panic!("fixture")
        };
        let Process::Owned(sentinel) = s[2].process else {
            panic!("fixture")
        };
        assert_eq!(
            m.plan(Goal::Stop, &s, 10),
            [
                Action::Stop(Component::Sentinel, sentinel),
                Action::Stop(Component::Auth, auth)
            ]
        );
        s[1] = STOP;
        s[2] = STOP;
        let Process::Owned(db) = s[0].process else {
            panic!("fixture")
        };
        assert_eq!(
            m.plan(Goal::Stop, &s, 10),
            [Action::Stop(Component::Ssdb, db)]
        );
    }
}
