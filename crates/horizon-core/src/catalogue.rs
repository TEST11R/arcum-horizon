//! Native catalogue contract migration. No persistence, grants or activation.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Name(String);
impl Name {
    pub fn parse(value: &str) -> Result<Self, Error> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(Error::InvalidName);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Family {
    Arcum,
    Sentinel,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rank {
    Passenger,
    PassengerPlus,
    Cargo,
    Action,
    Custom,
}
impl Rank {
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "Passenger" => Ok(Self::Passenger),
            "Passenger+" => Ok(Self::PassengerPlus),
            "Cargo" => Ok(Self::Cargo),
            "Action" => Ok(Self::Action),
            "Custom" => Ok(Self::Custom),
            _ => Err(Error::InvalidRank),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Passenger => "Passenger",
            Self::PassengerPlus => "Passenger+",
            Self::Cargo => "Cargo",
            Self::Action => "Action",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidName,
    InvalidRank,
    InvalidRevision,
    Duplicate,
    UnknownZone,
    UnknownApplication,
    WrongRuntime,
    WrongTenant,
    StaleRevision,
    EmptyOperations,
    EmptyCapabilities,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ZoneKey {
    pub tenant: Name,
    pub zone: Name,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Zone {
    pub key: ZoneKey,
    pub zero_id: Name,
    pub mini_id: Name,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct AppKey {
    pub zone: ZoneKey,
    pub app: Name,
    pub deployment: Name,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Mcp,
    Http,
    Custom,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ServiceKey {
    pub app: AppKey,
    pub service: Name,
}

/// An ordered, bounded set of exact names in one deployment. This neither
/// enumerates the app nor asserts an atomic snapshot or any authorization.
#[derive(Debug)]
pub struct NamedServices<'a> {
    keys: Vec<&'a ServiceKey>,
}

pub const MAX_NAMED_SERVICES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamedServicesError {
    Size,
    Scope,
    Duplicate,
}

impl<'a> NamedServices<'a> {
    pub fn new(keys: &[&'a ServiceKey]) -> Result<Self, NamedServicesError> {
        if !(1..=MAX_NAMED_SERVICES).contains(&keys.len()) {
            return Err(NamedServicesError::Size);
        }
        let app = &keys[0].app;
        let mut names = BTreeSet::new();
        for key in keys {
            if &key.app != app {
                return Err(NamedServicesError::Scope);
            }
            if !names.insert(&key.service) {
                return Err(NamedServicesError::Duplicate);
            }
        }
        Ok(Self {
            keys: keys.to_vec(),
        })
    }

    pub fn app(&self) -> &'a AppKey {
        &self.keys[0].app
    }

    pub fn keys(&self) -> &[&'a ServiceKey] {
        &self.keys
    }
}

#[cfg(test)]
mod named_services_tests {
    use super::*;

    #[test]
    fn exact_names_preserve_order_and_reject_mixed_coordinates() {
        let n = |s| Name::parse(s).unwrap();
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("EU1"),
                },
                app: n("shop"),
                deployment: n("primary"),
            },
            service: n("first"),
        };
        let second = ServiceKey {
            service: n("second"),
            ..key.clone()
        };
        let keys = [&second, &key];
        let selected = NamedServices::new(&keys).unwrap();
        assert_eq!(selected.keys(), &keys);
        assert_eq!(selected.app(), &key.app);
        assert_eq!(
            NamedServices::new(&[]).unwrap_err(),
            NamedServicesError::Size
        );
        assert_eq!(
            NamedServices::new(&[&key; MAX_NAMED_SERVICES + 1]).unwrap_err(),
            NamedServicesError::Size
        );
        assert_eq!(
            NamedServices::new(&[&key, &key]).unwrap_err(),
            NamedServicesError::Duplicate
        );
        for mut outside in [
            second.clone(),
            second.clone(),
            second.clone(),
            second.clone(),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, mut item)| {
            match i {
                0 => item.app.zone.tenant = n("other"),
                1 => item.app.zone.zone = n("EU2"),
                2 => item.app.app = n("other"),
                _ => item.app.deployment = n("other"),
            }
            item
        }) {
            assert_eq!(
                NamedServices::new(&[&key, &outside]).unwrap_err(),
                NamedServicesError::Scope
            );
            outside.service = n("first");
            assert_eq!(
                NamedServices::new(&[&key, &outside]).unwrap_err(),
                NamedServicesError::Scope
            );
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceDefinition {
    pub key: ServiceKey,
    pub revision: u64,
    pub protocol: Protocol,
    pub operations: BTreeSet<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct WorkerTypeKey {
    pub family: Family,
    pub kind: Name,
    pub version: Name,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerDefinition {
    pub key: WorkerTypeKey,
    pub rank: Rank,
    pub capabilities: BTreeSet<Name>,
    pub artifact_digest: [u8; 32],
}

/// An inert projection for contract tests and migration previews.
/// Do not use as the authoritative service directory or a durable fallback.
/// No method authorizes actions or publishes public endpoints.
#[derive(Default)]
pub struct DraftCatalogue {
    zones: BTreeMap<ZoneKey, Zone>,
    apps: BTreeSet<AppKey>,
    services: BTreeMap<ServiceKey, ServiceDefinition>,
    worker_types: BTreeMap<WorkerTypeKey, WorkerDefinition>,
}
impl DraftCatalogue {
    pub fn add_zone(&mut self, zone: Zone) -> Result<(), Error> {
        if self.zones.contains_key(&zone.key)
            || self
                .zones
                .values()
                .any(|z| z.mini_id == zone.mini_id || z.zero_id == zone.zero_id)
        {
            return Err(Error::Duplicate);
        }
        self.zones.insert(zone.key.clone(), zone);
        Ok(())
    }
    pub fn add_app(&mut self, key: AppKey, mini_id: &Name) -> Result<(), Error> {
        let zone = self.zones.get(&key.zone).ok_or(Error::UnknownZone)?;
        if &zone.mini_id != mini_id {
            return Err(Error::WrongRuntime);
        }
        if !self.apps.insert(key) {
            return Err(Error::Duplicate);
        }
        Ok(())
    }
    /// Inputs are draft metadata, not proof of actor authentication.
    pub fn set_service(
        &mut self,
        tenant: &Name,
        mini_id: &Name,
        service: ServiceDefinition,
    ) -> Result<(), Error> {
        if &service.key.app.zone.tenant != tenant {
            return Err(Error::WrongTenant);
        }
        let zone = self
            .zones
            .get(&service.key.app.zone)
            .ok_or(Error::UnknownZone)?;
        if &zone.mini_id != mini_id {
            return Err(Error::WrongRuntime);
        }
        if !self.apps.contains(&service.key.app) {
            return Err(Error::UnknownApplication);
        }
        if service.revision == 0 {
            return Err(Error::InvalidRevision);
        }
        if service.operations.is_empty() {
            return Err(Error::EmptyOperations);
        }
        if self
            .services
            .get(&service.key)
            .is_some_and(|old| old.revision >= service.revision)
        {
            return Err(Error::StaleRevision);
        }
        self.services.insert(service.key.clone(), service);
        Ok(())
    }
    pub fn add_worker_type(&mut self, worker: WorkerDefinition) -> Result<(), Error> {
        if worker.capabilities.is_empty() {
            return Err(Error::EmptyCapabilities);
        }
        if self.worker_types.contains_key(&worker.key) {
            return Err(Error::Duplicate);
        }
        self.worker_types.insert(worker.key.clone(), worker);
        Ok(())
    }
    pub fn service(&self, tenant: &Name, key: &ServiceKey) -> Option<&ServiceDefinition> {
        if tenant != &key.app.zone.tenant {
            return None;
        }
        self.services.get(key)
    }
    pub fn worker_types(&self, family: Family) -> impl Iterator<Item = &WorkerDefinition> {
        self.worker_types
            .values()
            .filter(move |w| w.key.family == family)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn zone() -> Zone {
        Zone {
            key: ZoneKey {
                tenant: n("tenant-a"),
                zone: n("EU-1"),
            },
            zero_id: n("zero-1"),
            mini_id: n("mini-1"),
        }
    }
    fn app(a: &str) -> AppKey {
        AppKey {
            zone: zone().key,
            app: n(a),
            deployment: n("dep-1"),
        }
    }
    fn service(a: &str, rev: u64) -> ServiceDefinition {
        ServiceDefinition {
            key: ServiceKey {
                app: app(a),
                service: n("inventory"),
            },
            revision: rev,
            protocol: Protocol::Mcp,
            operations: BTreeSet::from([n("read")]),
        }
    }
    fn setup() -> DraftCatalogue {
        let mut c = DraftCatalogue::default();
        c.add_zone(zone()).unwrap();
        c.add_app(app("terminal"), &n("mini-1")).unwrap();
        c.add_app(app("sellxbuy"), &n("mini-1")).unwrap();
        c
    }
    #[test]
    fn exact_legacy_ranks() {
        for label in ["Passenger", "Passenger+", "Cargo", "Action", "Custom"] {
            assert_eq!(Rank::parse(label).unwrap().label(), label);
        }
        assert_eq!(Rank::parse("admin"), Err(Error::InvalidRank));
    }
    #[test]
    fn names_bounded() {
        for bad in ["", "../ a", "a/b", "a b", "\n"] {
            assert!(Name::parse(bad).is_err());
        }
        assert!(Name::parse(&"a".repeat(129)).is_err());
    }
    #[test]
    fn one_mini_and_zero_per_zone() {
        let mut c = setup();
        let mut z = zone();
        z.key.zone = n("EU-2");
        assert_eq!(c.add_zone(z.clone()), Err(Error::Duplicate));
        z.mini_id = n("mini-2");
        assert_eq!(c.add_zone(z.clone()), Err(Error::Duplicate));
        z.zero_id = n("zero-2");
        assert!(c.add_zone(z).is_ok());
    }
    #[test]
    fn wrong_runtime_and_unknown_zone() {
        let mut c = setup();
        assert_eq!(
            c.add_app(app("other"), &n("mini-2")),
            Err(Error::WrongRuntime)
        );
        let mut a = app("other");
        a.zone.zone = n("US-1");
        assert_eq!(c.add_app(a, &n("mini-1")), Err(Error::UnknownZone));
    }
    #[test]
    fn applications_share_mini_not_namespace() {
        let mut c = setup();
        let t = service("terminal", 1);
        let s = service("sellxbuy", 1);
        c.set_service(&n("tenant-a"), &n("mini-1"), t.clone())
            .unwrap();
        c.set_service(&n("tenant-a"), &n("mini-1"), s.clone())
            .unwrap();
        assert_eq!(c.service(&n("tenant-a"), &t.key), Some(&t));
        assert_eq!(c.service(&n("tenant-a"), &s.key), Some(&s));
        assert!(c.service(&n("tenant-b"), &t.key).is_none());
    }
    #[test]
    fn service_revision_and_scope_fences() {
        let mut c = setup();
        assert_eq!(
            c.set_service(&n("tenant-b"), &n("mini-1"), service("terminal", 1)),
            Err(Error::WrongTenant)
        );
        assert_eq!(
            c.set_service(&n("tenant-a"), &n("mini-2"), service("terminal", 1)),
            Err(Error::WrongRuntime)
        );
        assert_eq!(
            c.set_service(&n("tenant-a"), &n("mini-1"), service("missing", 1)),
            Err(Error::UnknownApplication)
        );
        assert_eq!(
            c.set_service(&n("tenant-a"), &n("mini-1"), service("terminal", 0)),
            Err(Error::InvalidRevision)
        );
        c.set_service(&n("tenant-a"), &n("mini-1"), service("terminal", 2))
            .unwrap();
        for rev in [1, 2] {
            assert_eq!(
                c.set_service(&n("tenant-a"), &n("mini-1"), service("terminal", rev)),
                Err(Error::StaleRevision)
            );
        }
        c.set_service(&n("tenant-a"), &n("mini-1"), service("terminal", 3))
            .unwrap();
    }
    #[test]
    fn empty_operations_denied() {
        let mut c = setup();
        let mut s = service("terminal", 1);
        s.operations.clear();
        assert_eq!(
            c.set_service(&n("tenant-a"), &n("mini-1"), s),
            Err(Error::EmptyOperations)
        );
    }
    #[test]
    fn catalogue_families_separate_and_duplicates_denied() {
        let mut c = setup();
        let mut w = WorkerDefinition {
            key: WorkerTypeKey {
                family: Family::Arcum,
                kind: n("health"),
                version: n("1"),
            },
            rank: Rank::Passenger,
            capabilities: BTreeSet::from([n("health.read")]),
            artifact_digest: [1; 32],
        };
        c.add_worker_type(w.clone()).unwrap();
        assert_eq!(c.add_worker_type(w.clone()), Err(Error::Duplicate));
        w.key.family = Family::Sentinel;
        c.add_worker_type(w.clone()).unwrap();
        assert_eq!(c.worker_types(Family::Arcum).count(), 1);
        assert_eq!(c.worker_types(Family::Sentinel).count(), 1);
        w.key.kind = n("empty");
        w.capabilities.clear();
        assert_eq!(c.add_worker_type(w), Err(Error::EmptyCapabilities));
    }
}
