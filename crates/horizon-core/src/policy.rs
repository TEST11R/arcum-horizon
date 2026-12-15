//! Port of the historical twelve-stage reference trace, not a route issuer.
//! Input flags are laboratory fixtures until an authenticated registry adapter exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    AppIdentity,
    RegionalGrant,
    Workflow,
    RegionalIdentity,
    WorkerBindingAndHealth,
    TechnologyProfile,
    TopologyEvidence,
    CanonicalAnpRelease,
    RouteTicket,
    RegionalAdmission,
    EndpointExecution,
    Feedback,
}
pub const STAGES: [Stage; 12] = [
    Stage::AppIdentity,
    Stage::RegionalGrant,
    Stage::Workflow,
    Stage::RegionalIdentity,
    Stage::WorkerBindingAndHealth,
    Stage::TechnologyProfile,
    Stage::TopologyEvidence,
    Stage::CanonicalAnpRelease,
    Stage::RouteTicket,
    Stage::RegionalAdmission,
    Stage::EndpointExecution,
    Stage::Feedback,
];
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Passed,
    Denied,
    ReferenceOnly,
    BlockedEvidence,
    NotReached,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Denied,
    BlockedEvidence,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReferenceTrace {
    states: [Status; 12],
    decision: Decision,
}
impl ReferenceTrace {
    pub fn states(&self) -> &[Status; 12] {
        &self.states
    }
    pub fn decision(&self) -> Decision {
        self.decision
    }
    pub fn execution_authorized(&self) -> bool {
        false
    }
    pub fn traffic_enabled(&self) -> bool {
        false
    }
    pub fn route_ticket_issued(&self) -> bool {
        false
    }
    pub fn agp_enabled(&self) -> bool {
        false
    }
}
/// All combinations stop before transport; never expose as an authority endpoint.
pub fn reference_trace(registry_fixture: [bool; 5]) -> ReferenceTrace {
    let mut states = [Status::NotReached; 12];
    for (i, passed) in registry_fixture.into_iter().enumerate() {
        if !passed {
            states[i] = Status::Denied;
            return ReferenceTrace {
                states,
                decision: Decision::Denied,
            };
        }
        states[i] = Status::Passed;
    }
    states[5] = Status::ReferenceOnly;
    states[6] = Status::BlockedEvidence;
    ReferenceTrace {
        states,
        decision: Decision::BlockedEvidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_pass_still_blocks() {
        let t = reference_trace([true; 5]);
        assert_eq!(t.decision(), Decision::BlockedEvidence);
        assert_eq!(
            t.states(),
            &[
                Status::Passed,
                Status::Passed,
                Status::Passed,
                Status::Passed,
                Status::Passed,
                Status::ReferenceOnly,
                Status::BlockedEvidence,
                Status::NotReached,
                Status::NotReached,
                Status::NotReached,
                Status::NotReached,
                Status::NotReached
            ]
        );
    }
    #[test]
    fn every_failed_gate_stops_later_stages() {
        for i in 0..5 {
            let mut g = [true; 5];
            g[i] = false;
            let t = reference_trace(g);
            assert_eq!(t.decision(), Decision::Denied);
            assert!(t.states()[..i].iter().all(|s| *s == Status::Passed));
            assert_eq!(t.states()[i], Status::Denied);
            assert!(t.states()[i + 1..].iter().all(|s| *s == Status::NotReached));
        }
    }
    #[test]
    fn no_fixture_can_authorize() {
        for mask in 0..32 {
            let t = reference_trace(std::array::from_fn(|i| mask & (1 << i) != 0));
            assert!(
                !t.execution_authorized()
                    && !t.traffic_enabled()
                    && !t.route_ticket_issued()
                    && !t.agp_enabled()
            );
        }
    }
}
