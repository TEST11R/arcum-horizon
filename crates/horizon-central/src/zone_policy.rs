//! Content commitment for a producer's full zone policy, not request input.
//! A digest is not producer identity, freshness, or an execution grant.
use horizon_core::{
    advisory::{OperationName, OperationScope, WorkerClass},
    catalogue::{AppKey, Name, Protocol, ServiceKey, ZoneKey},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ROWS: usize = 4096;
const MAX_OPERATIONS: usize = 256;
type Selector = (ServiceKey, OperationName, u8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Shape,
    Scope,
    Duplicate,
    Reference,
}

/// Exact source revisions, respectively for enrolled identities, the service
/// catalogue, Auth grants, and the AMF workflow/readiness view.
pub struct SourceRevisions {
    pub enrollment: u64,
    pub catalogue: u64,
    pub grants: u64,
    pub workforce: u64,
}

pub struct AppFact {
    pub app: AppKey,
    pub verifying_key: [u8; 32],
    pub active: bool,
}

pub struct ServiceFact {
    pub key: ServiceKey,
    pub operations: BTreeSet<OperationName>,
    pub protocol: Protocol,
    pub revision: u64,
    pub max_payload_bytes: u32,
}

pub struct GrantFact {
    pub scope: OperationScope,
    pub revision: u64,
    pub active: bool,
}

pub struct WorkerFact {
    pub scope: OperationScope,
    pub workflow_revision: u64,
    pub worker: Name,
    pub ready: bool,
}

pub struct ZoneFacts {
    pub destination: ZoneKey,
    pub region_key: [u8; 32],
    pub sources: SourceRevisions,
    pub apps: Vec<AppFact>,
    pub services: Vec<ServiceFact>,
    pub grants: Vec<GrantFact>,
    pub workers: Vec<WorkerFact>,
}

/// Immutable, validated facts from one zone. Construction checks structure,
/// not that the caller is authoritative or that its inputs are complete.
pub struct ZonePolicy {
    destination: ZoneKey,
    region_key: [u8; 32],
    source_revisions: [u64; 4],
    apps: BTreeMap<AppKey, AppFact>,
    services: BTreeMap<ServiceKey, ServiceFact>,
    grants: BTreeMap<Selector, GrantFact>,
    workers: BTreeMap<(Selector, Name), WorkerFact>,
}

fn revision(value: u64) -> bool {
    (1..=i64::MAX as u64).contains(&value)
}

fn class(class: WorkerClass) -> u8 {
    match class {
        WorkerClass::Transport => 1,
        WorkerClass::Passenger => 2,
        WorkerClass::PassengerPlus => 3,
        WorkerClass::Shield => 4,
        WorkerClass::ActionMcp => 5,
        WorkerClass::Custom => 6,
    }
}

fn selector(scope: &OperationScope) -> Selector {
    (
        scope.service.clone(),
        scope.operation.clone(),
        class(scope.worker_class),
    )
}

impl ZonePolicy {
    pub fn new(facts: ZoneFacts) -> Result<Self, Error> {
        let source_revisions = [
            facts.sources.enrollment,
            facts.sources.catalogue,
            facts.sources.grants,
            facts.sources.workforce,
        ];
        let destination = facts.destination;
        if facts.region_key == [0; 32]
            || !source_revisions.into_iter().all(revision)
            || [
                facts.apps.len(),
                facts.services.len(),
                facts.grants.len(),
                facts.workers.len(),
            ]
            .into_iter()
            .any(|count| count > MAX_ROWS)
        {
            return Err(Error::Shape);
        }
        let mut apps = BTreeMap::new();
        for fact in facts.apps {
            if fact.app.zone.tenant != destination.tenant {
                return Err(Error::Scope);
            }
            if fact.verifying_key == [0; 32] || fact.verifying_key == facts.region_key {
                return Err(Error::Shape);
            }
            if apps.insert(fact.app.clone(), fact).is_some() {
                return Err(Error::Duplicate);
            }
        }
        let mut services = BTreeMap::new();
        for fact in facts.services {
            if !apps.contains_key(&fact.key.app) {
                return Err(Error::Reference);
            }
            if !revision(fact.revision)
                || !(1..=MAX_OPERATIONS).contains(&fact.operations.len())
                || !(64..=65_536).contains(&fact.max_payload_bytes)
            {
                return Err(Error::Shape);
            }
            if services.insert(fact.key.clone(), fact).is_some() {
                return Err(Error::Duplicate);
            }
        }
        let check_scope = |scope: &OperationScope| {
            if scope.destination != destination {
                return Err(Error::Scope);
            }
            if !services
                .get(&scope.service)
                .is_some_and(|s| s.operations.contains(&scope.operation))
            {
                return Err(Error::Reference);
            }
            Ok(())
        };
        let mut grants = BTreeMap::new();
        for fact in facts.grants {
            check_scope(&fact.scope)?;
            if !revision(fact.revision) {
                return Err(Error::Shape);
            }
            if grants.insert(selector(&fact.scope), fact).is_some() {
                return Err(Error::Duplicate);
            }
        }
        let mut workers = BTreeMap::new();
        for fact in facts.workers {
            check_scope(&fact.scope)?;
            if !revision(fact.workflow_revision) {
                return Err(Error::Shape);
            }
            if workers
                .insert((selector(&fact.scope), fact.worker.clone()), fact)
                .is_some()
            {
                return Err(Error::Duplicate);
            }
        }
        Ok(Self {
            destination,
            region_key: facts.region_key,
            source_revisions,
            apps,
            services,
            grants,
            workers,
        })
    }

    pub fn destination(&self) -> &ZoneKey {
        &self.destination
    }

    /// Every fact, including inactive entries and unrelated applications, is
    /// committed in canonical order. No lengths depend on a request.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"HZPOL001");
        zone(&mut h, &self.destination);
        h.update(self.region_key);
        for rev in self.source_revisions {
            h.update(rev.to_be_bytes());
        }
        count(&mut h, self.apps.len());
        for (key, fact) in &self.apps {
            app(&mut h, key);
            h.update(fact.verifying_key);
            h.update([u8::from(fact.active)]);
        }
        count(&mut h, self.services.len());
        for (key, fact) in &self.services {
            service(&mut h, key);
            h.update([match fact.protocol {
                Protocol::Http => 1,
                Protocol::Mcp => 2,
                Protocol::Custom => 3,
            }]);
            h.update(fact.revision.to_be_bytes());
            h.update(fact.max_payload_bytes.to_be_bytes());
            count(&mut h, fact.operations.len());
            for operation in &fact.operations {
                field(&mut h, operation.as_str());
            }
        }
        count(&mut h, self.grants.len());
        for (key, fact) in &self.grants {
            scope(&mut h, key);
            h.update(fact.revision.to_be_bytes());
            h.update([u8::from(fact.active)]);
        }
        count(&mut h, self.workers.len());
        for ((key, worker), fact) in &self.workers {
            scope(&mut h, key);
            field(&mut h, worker.as_str());
            h.update(fact.workflow_revision.to_be_bytes());
            h.update([u8::from(fact.ready)]);
        }
        h.finalize().into()
    }
}

fn count(h: &mut Sha256, n: usize) {
    h.update(
        u16::try_from(n)
            .expect("policy field length bounded")
            .to_be_bytes(),
    );
}
fn field(h: &mut Sha256, value: &str) {
    count(h, value.len());
    h.update(value.as_bytes());
}
fn zone(h: &mut Sha256, key: &ZoneKey) {
    field(h, key.tenant.as_str());
    field(h, key.zone.as_str());
}
fn app(h: &mut Sha256, key: &AppKey) {
    zone(h, &key.zone);
    field(h, key.app.as_str());
    field(h, key.deployment.as_str());
}
fn service(h: &mut Sha256, key: &ServiceKey) {
    app(h, &key.app);
    field(h, key.service.as_str());
}
fn scope(h: &mut Sha256, (key, operation, class): &Selector) {
    service(h, key);
    field(h, operation.as_str());
    h.update([*class]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    fn fixture() -> ZoneFacts {
        let destination = ZoneKey {
            tenant: name("owner"),
            zone: name("EU2"),
        };
        let app = |label: &str, key| AppFact {
            app: AppKey {
                zone: ZoneKey {
                    zone: name("EU1"),
                    ..destination.clone()
                },
                app: name(label),
                deployment: name("native"),
            },
            verifying_key: [key; 32],
            active: true,
        };
        let apps = vec![app("shop", 2), app("notes", 3)];
        let service = ServiceKey {
            app: apps[0].app.clone(),
            service: name("orders"),
        };
        let operation = OperationName::parse("GET /orders").unwrap();
        let scope = OperationScope {
            service: service.clone(),
            destination: destination.clone(),
            operation: operation.clone(),
            worker_class: WorkerClass::Passenger,
        };
        ZoneFacts {
            destination,
            region_key: [1; 32],
            sources: SourceRevisions {
                enrollment: 5,
                catalogue: 6,
                grants: 7,
                workforce: 8,
            },
            apps,
            services: vec![ServiceFact {
                key: service,
                operations: [operation].into_iter().collect(),
                protocol: Protocol::Http,
                revision: 2,
                max_payload_bytes: 512,
            }],
            grants: vec![GrantFact {
                scope: scope.clone(),
                revision: 3,
                active: true,
            }],
            workers: vec![WorkerFact {
                scope,
                workflow_revision: 4,
                worker: name("one"),
                ready: true,
            }],
        }
    }

    #[test]
    fn digest_includes_unrelated_entries_and_all_source_revisions() {
        let base = ZonePolicy::new(fixture()).unwrap().fingerprint();
        let mut facts = fixture();
        facts.apps.reverse();
        assert_eq!(ZonePolicy::new(facts).unwrap().fingerprint(), base);
        let mut unrelated = fixture();
        unrelated.apps[1].active = false;
        assert_ne!(ZonePolicy::new(unrelated).unwrap().fingerprint(), base);
        let mut other_revision = fixture();
        other_revision.sources.workforce += 1;
        assert_ne!(ZonePolicy::new(other_revision).unwrap().fingerprint(), base);
        let mut worker_change = fixture();
        worker_change.workers[0].ready = false;
        assert_ne!(ZonePolicy::new(worker_change).unwrap().fingerprint(), base);
    }

    #[test]
    fn a_partial_or_ambiguous_policy_cannot_reconstitute_missing_facts() {
        let mut partial = fixture();
        partial.services.clear();
        assert!(matches!(ZonePolicy::new(partial), Err(Error::Reference)));
        let mut wrong_zone = fixture();
        wrong_zone.workers[0].scope.destination.zone = name("EU3");
        assert!(matches!(ZonePolicy::new(wrong_zone), Err(Error::Scope)));
        let mut duplicates = fixture();
        let mut other = fixture();
        duplicates.apps.push(other.apps.remove(0));
        assert!(matches!(ZonePolicy::new(duplicates), Err(Error::Duplicate)));
        let mut wrong_revision = fixture();
        wrong_revision.sources.grants = 0;
        assert!(matches!(ZonePolicy::new(wrong_revision), Err(Error::Shape)));
    }
}
