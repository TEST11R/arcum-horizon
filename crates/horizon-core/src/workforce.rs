//! Central, read-only workforce eligibility. Inputs must come from current,
//! independently verified authority and a complete worker lease snapshot.
//! No grant, capacity reservation, transport selection or dispatch is issued.
use crate::catalogue::{AppKey, Family, Name, Rank, WorkerDefinition, ZoneKey};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Workload {
    Request,
    Streaming,
    Object,
    Tool,
    Custom,
}

impl Workload {
    pub fn legacy_label(self) -> &'static str {
        match self {
            Self::Request => "Request / response",
            Self::Streaming => "Streaming session",
            Self::Object => "File / object transfer",
            Self::Tool => "MCP / tool action",
            Self::Custom => "Custom workload",
        }
    }

    pub fn compatible(self, rank: Rank) -> bool {
        match rank {
            Rank::Passenger => self == Self::Request,
            Rank::PassengerPlus => matches!(self, Self::Request | Self::Streaming),
            Rank::Cargo => self == Self::Object,
            Rank::Action => self == Self::Tool,
            Rank::Custom => true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scope {
    pub app: AppKey,
    pub worker: Name,
    pub workload: Workload,
    pub capability: Name,
    pub package: [u8; 32],
    pub external: bool,
}

pub struct Lease<'a> {
    pub id: &'a Name,
    pub scope: &'a Scope,
    pub starts: u64,
    pub expires: u64,
    pub revoked: bool,
}

/// Signed time is measured in Unix seconds. Retain subsecond precision
/// in the observation so the v3.7 heartbeat limit is never rounded up.
pub fn heartbeat_current(observed: std::time::Duration, heartbeat: Option<u64>) -> bool {
    use std::time::Duration;
    heartbeat
        .filter(|at| *at != 0)
        .and_then(|at| observed.checked_sub(Duration::from_secs(at)))
        .is_some_and(|age| age <= Duration::from_secs(120))
}

pub struct Worker<'a> {
    pub id: &'a Name,
    pub zone: &'a ZoneKey,
    pub definition: &'a WorkerDefinition,
    pub workloads: &'a BTreeSet<Workload>,
    pub declared: &'a BTreeSet<Name>,
    pub approved: bool,
    pub heartbeat: Option<u64>,
}

pub struct Approval<'a> {
    pub scope: &'a Scope,
    pub valid_from: u64,
    pub expires: u64,
    pub revoked: bool,
    pub concurrency_limit: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Denial {
    Scope,
    Approval,
    Heartbeat,
    Capability,
    InvalidSnapshot,
    Capacity,
    Duplicate,
    Lease,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Observation {
    MayRequestLease,
    ExistingLeaseMatches,
}

/// Check a complete current set for this worker. None requests a new
/// allocation preview. Some requires the exact previously issued lease.
/// Times are Unix seconds. The v3.7 three-lease ceiling bounds owner policy.
pub fn assess(
    now: u64,
    requested: &Scope,
    approval: &Approval<'_>,
    worker: &Worker<'_>,
    leases: &[Lease<'_>],
    existing: Option<&Name>,
) -> Result<Observation, Denial> {
    let definition = worker.definition;
    if requested.external
        || definition.key.family != Family::Arcum
        || requested.worker != *worker.id
        || requested.app.zone != *worker.zone
        || requested.package == [0; 32]
        || requested.package != definition.artifact_digest
        || requested != approval.scope
    {
        return Err(Denial::Scope);
    }
    if !worker.approved || approval.revoked || now < approval.valid_from || now >= approval.expires
    {
        return Err(Denial::Approval);
    }
    if !heartbeat_current(std::time::Duration::from_secs(now), worker.heartbeat) {
        return Err(Denial::Heartbeat);
    }
    if !worker.workloads.contains(&requested.workload)
        || worker
            .workloads
            .iter()
            .any(|w| !w.compatible(definition.rank))
        || !worker.declared.contains(&requested.capability)
        || !worker.declared.is_subset(&definition.capabilities)
    {
        return Err(Denial::Capability);
    }
    let mut seen = BTreeSet::new();
    let mut count = 0;
    let mut matching = None;
    for lease in leases {
        if lease.scope.worker != *worker.id
            || lease.scope.app.zone != *worker.zone
            || lease.starts >= lease.expires
            || !seen.insert(lease.id)
        {
            return Err(Denial::InvalidSnapshot);
        }
        if lease.revoked || now < lease.starts || now >= lease.expires {
            continue;
        }
        count += 1;
        if lease.scope.app == requested.app
            && lease.scope.workload == requested.workload
            && matching.replace(lease).is_some()
        {
            return Err(Denial::InvalidSnapshot);
        }
    }
    let limit = approval.concurrency_limit.min(3);
    if count > limit || (existing.is_none() && count == limit) {
        return Err(Denial::Capacity);
    }
    match (existing, matching) {
        (None, None) => Ok(Observation::MayRequestLease),
        (None, Some(_)) => Err(Denial::Duplicate),
        (Some(id), Some(lease)) if lease.id == id && lease.scope == requested => {
            Ok(Observation::ExistingLeaseMatches)
        }
        _ => Err(Denial::Lease),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::WorkerTypeKey;
    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn heartbeat_has_no_fractional_grace_period() {
        use std::time::Duration;
        let boundary = Duration::from_secs(200);
        assert!(heartbeat_current(boundary, Some(80)));
        assert!(!heartbeat_current(
            boundary + Duration::from_nanos(1),
            Some(80)
        ));
        for missing in [Some(0), None, Some(201)] {
            assert!(!heartbeat_current(boundary, missing));
        }
    }

    #[test]
    fn original_rank_matrix() {
        use Workload::*;
        for (rank, expected) in [
            (Rank::Passenger, [true, false, false, false, false]),
            (Rank::PassengerPlus, [true, true, false, false, false]),
            (Rank::Cargo, [false, false, true, false, false]),
            (Rank::Action, [false, false, false, true, false]),
            (Rank::Custom, [true; 5]),
        ] {
            assert_eq!(
                [Request, Streaming, Object, Tool, Custom].map(|w| w.compatible(rank)),
                expected
            );
        }
    }

    #[test]
    fn exact_lease_and_live_intersection() {
        let zone = ZoneKey {
            tenant: name("a"),
            zone: name("eu"),
        };
        let scope = Scope {
            app: AppKey {
                zone: zone.clone(),
                app: name("shop"),
                deployment: name("one"),
            },
            worker: name("worker"),
            workload: Workload::Request,
            capability: name("items"),
            package: [1; 32],
            external: false,
        };
        let mut definition = WorkerDefinition {
            key: WorkerTypeKey {
                family: Family::Arcum,
                kind: name("catalogue"),
                version: name("v1"),
            },
            rank: Rank::Passenger,
            capabilities: BTreeSet::from([name("items")]),
            artifact_digest: [1; 32],
        };
        let declared = definition.capabilities.clone();
        let workloads = BTreeSet::from([Workload::Request]);
        let mut worker = Worker {
            id: &scope.worker,
            zone: &zone,
            definition: &definition,
            workloads: &workloads,
            declared: &declared,
            approved: true,
            heartbeat: Some(80),
        };
        let mut grant = Approval {
            scope: &scope,
            valid_from: 100,
            expires: 300,
            revoked: false,
            concurrency_limit: 8,
        };
        let id = name("lease");
        let mut leases = [Lease {
            id: &id,
            scope: &scope,
            starts: 150,
            expires: 210,
            revoked: false,
        }];
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Ok(Observation::MayRequestLease)
        );
        assert_eq!(
            assess(200, &scope, &grant, &worker, &leases, None),
            Err(Denial::Duplicate)
        );
        assert_eq!(
            assess(200, &scope, &grant, &worker, &leases, Some(&id)),
            Ok(Observation::ExistingLeaseMatches)
        );
        assert_eq!(
            assess(200, &scope, &grant, &worker, &leases, Some(&name("other"))),
            Err(Denial::Lease)
        );
        assert_eq!(
            assess(201, &scope, &grant, &worker, &leases, Some(&id)),
            Err(Denial::Heartbeat)
        );
        worker.heartbeat = Some(205);
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Err(Denial::Heartbeat)
        );
        assert_eq!(
            assess(210, &scope, &grant, &worker, &leases, Some(&id)),
            Err(Denial::Lease)
        );
        worker.heartbeat = Some(199);
        leases[0].revoked = true;
        assert_eq!(
            assess(200, &scope, &grant, &worker, &leases, Some(&id)),
            Err(Denial::Lease)
        );
        let mut foreign = scope.clone();
        foreign.app.deployment = name("two");
        assert_eq!(
            assess(200, &foreign, &grant, &worker, &[], None),
            Err(Denial::Scope)
        );
        grant.revoked = true;
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Err(Denial::Approval)
        );
        grant.revoked = false;
        let others = ["a", "b", "c"].map(|s| {
            let mut x = scope.clone();
            x.app.app = name(s);
            x
        });
        let occupied: Vec<_> = others
            .iter()
            .map(|s| Lease {
                id: &s.app.app,
                scope: s,
                starts: 100,
                expires: 300,
                revoked: false,
            })
            .collect();
        assert_eq!(
            assess(200, &scope, &grant, &worker, &occupied, None),
            Err(Denial::Capacity)
        );
        grant.concurrency_limit = 1;
        assert_eq!(
            assess(200, &scope, &grant, &worker, &occupied[..1], None),
            Err(Denial::Capacity)
        );
        let invalid = BTreeSet::from([Workload::Request, Workload::Tool]);
        worker.workloads = &invalid;
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Err(Denial::Capability)
        );
        worker.workloads = &workloads;
        let empty = BTreeSet::new();
        worker.declared = &empty;
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Err(Denial::Capability)
        );
        worker.declared = &declared;
        worker.approved = false;
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Err(Denial::Approval)
        );
        worker.approved = true;
        let mut external = scope.clone();
        external.external = true;
        let external_approval = Approval {
            scope: &external,
            ..grant
        };
        assert_eq!(
            assess(200, &external, &external_approval, &worker, &[], None),
            Err(Denial::Scope)
        );
        let duplicate = [1, 2].map(|_| Lease {
            id: &id,
            scope: &scope,
            starts: 100,
            expires: 300,
            revoked: false,
        });
        assert_eq!(
            assess(200, &scope, &grant, &worker, &duplicate, None),
            Err(Denial::InvalidSnapshot)
        );
        definition.key.family = Family::Sentinel;
        let worker = Worker {
            id: &scope.worker,
            zone: &zone,
            definition: &definition,
            workloads: &workloads,
            declared: &declared,
            approved: true,
            heartbeat: Some(199),
        };
        assert_eq!(
            assess(200, &scope, &grant, &worker, &[], None),
            Err(Denial::Scope)
        );
    }
}
