//! Content commitment for a producer's full zone policy, not request input.
//! A digest is not producer identity, freshness, or an execution grant.
use crate::{
    intent_signature,
    regional_advisory::PolicyProjection,
    zone_catalogue::{CatalogueEvidence, NativeId},
};
use horizon_core::{
    advisory::{
        evaluate_policy, CurrentGrant, CurrentService, CurrentWorker, IntentBinding, OperationName,
        OperationScope, RecordedIntent, WorkerClass,
    },
    catalogue::{AppKey, Name, Protocol, ServiceKey, Zone, ZoneKey},
};
use horizon_store::{
    nonce::fenced::{Fence, PolicyStamp, Snapshot},
    zone::{ActivePlacement, Registry},
    Store,
};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

const MAX_ROWS: usize = 4096;
const MAX_OPERATIONS: usize = 256;
type Selector = (ServiceKey, OperationName, u8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Shape,
    Scope,
    Duplicate,
    Reference,
    Signature,
    Time,
}

#[derive(Debug, Eq, PartialEq)]
pub enum IntentCheckError {
    Policy(Error),
    Signature(intent_signature::Error),
    Facts(horizon_core::advisory::Denial),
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
    pub auth_principal: Name,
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
    pub placement: PlacementFact,
    pub region_key: [u8; 32],
    pub sources: SourceRevisions,
    pub apps: Vec<AppFact>,
    pub services: Vec<ServiceFact>,
    pub grants: Vec<GrantFact>,
    pub workers: Vec<WorkerFact>,
}

/// Central registry identity metadata; the region verification key still
/// comes from its independently authenticated identity authority.
pub struct PlacementFact {
    pub zero: Name,
    pub mini: Name,
    pub revision: i64,
}

/// Immutable, validated facts from one zone. Construction checks structure,
/// not that the caller is authoritative or that its inputs are complete.
pub struct ZonePolicy {
    destination: ZoneKey,
    placement: PlacementFact,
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
        if facts.placement.revision <= 0
            || facts.region_key == [0; 32]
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
            placement: facts.placement,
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

    pub fn matches_placement(&self, observed: &ActivePlacement) -> bool {
        self.matches_registry_fact(observed.zone(), observed.revision())
    }

    fn matches_registry_fact(&self, zone: &Zone, revision: i64) -> bool {
        self.destination == zone.key
            && self.placement.zero == zone.zero_id
            && self.placement.mini == zone.mini_id
            && self.placement.revision == revision
    }

    /// Compare the policy's exact application coverage and service contents
    /// with real, session-bound native observations. This does not authenticate
    /// app enumeration or assert an atomic whole-zone revision.
    pub fn matches_catalogue(&self, evidence: &CatalogueEvidence<'_>) -> bool {
        self.matches_coverage(evidence.tenant(), evidence.apps().map(|(app, _)| app))
            && self.matches_services(evidence.apps().flat_map(|(_, records)| records.services()))
    }

    fn matches_coverage<'a>(&self, tenant: &Name, apps: impl Iterator<Item = &'a AppKey>) -> bool {
        &self.destination.tenant == tenant && self.apps.keys().eq(apps)
    }

    fn matches_services<'a>(&self, mut observed: impl Iterator<Item = CurrentService<'a>>) -> bool {
        self.services.values().all(|row| {
            observed
                .next()
                .is_some_and(|current| service_definition(row).same_definition(&current))
        }) && observed.next().is_none()
    }

    /// Every fact, including inactive entries and unrelated applications, is
    /// committed in canonical order. No lengths depend on a request.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"HZPOL003");
        zone(&mut h, &self.destination);
        field(&mut h, self.placement.zero.as_str());
        field(&mut h, self.placement.mini.as_str());
        h.update(self.placement.revision.to_be_bytes());
        h.update(self.region_key);
        for rev in self.source_revisions {
            h.update(rev.to_be_bytes());
        }
        count(&mut h, self.apps.len());
        for (key, fact) in &self.apps {
            app(&mut h, key);
            field(&mut h, fact.auth_principal.as_str());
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

const SIGNED_TAG: &[u8; 8] = b"HZPSIG01";
const PAYLOAD_LEN: usize = 96;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Validity {
    pub starts_at: u64,
    pub ends_before: u64,
}

impl Validity {
    fn includes(self, time: u64) -> bool {
        self.starts_at <= time && time < self.ends_before
    }
}

/// Build only the bytes the independent policy producer must sign. This
/// helper carries no signing key and cannot authenticate a producer.
pub fn signing_payload(
    policy: &ZonePolicy,
    producer: &[u8; 32],
    revision_number: NonZeroU64,
    validity: Validity,
) -> Result<[u8; PAYLOAD_LEN], Error> {
    if *producer == [0; 32]
        || *producer == policy.region_key
        || policy
            .apps
            .values()
            .any(|app| &app.verifying_key == producer)
        || !revision(revision_number.get())
        || !revision(validity.starts_at)
        || !revision(validity.ends_before)
        || validity.ends_before <= validity.starts_at
    {
        return Err(Error::Shape);
    }
    let mut bytes = [0; PAYLOAD_LEN];
    bytes[..8].copy_from_slice(SIGNED_TAG);
    bytes[8..16].copy_from_slice(&revision_number.get().to_be_bytes());
    bytes[16..24].copy_from_slice(&validity.starts_at.to_be_bytes());
    bytes[24..32].copy_from_slice(&validity.ends_before.to_be_bytes());
    bytes[32..64].copy_from_slice(producer);
    bytes[64..].copy_from_slice(&policy.fingerprint());
    Ok(bytes)
}

/// An immutable verified declaration, not proof of a current native
/// publication and not authority to admit or dispatch any operation.
pub struct VerifiedZonePolicy {
    policy: ZonePolicy,
    producer: [u8; 32],
    stamp: PolicyStamp,
    validity: Validity,
}

/// Exact active native observation and fresh confirmation request IDs.
pub struct PlacementFence<'a> {
    pub evidence: &'a ActivePlacement,
    pub before: [NativeId; 2],
    pub after: [NativeId; 2],
}

impl PlacementFence<'_> {
    pub(crate) fn validate_ids(
        &self,
        operation_ids: impl IntoIterator<Item = NativeId>,
    ) -> Result<(), horizon_store::Error> {
        let ids = self.evidence.observation_ids();
        distinct_placement_ids(ids, self.before, self.after, operation_ids)
    }

    pub(crate) fn confirm(
        &self,
        registry: &Registry,
        index: usize,
        allowed: &dyn Fn() -> bool,
    ) -> bool {
        let Some(ids) = [self.before, self.after].get(index).copied() else {
            return false;
        };
        registry
            .confirm_active_while(ids, self.evidence, allowed)
            .is_ok()
    }
}

fn distinct_placement_ids(
    observed: [NativeId; 2],
    before: [NativeId; 2],
    after: [NativeId; 2],
    operation: impl IntoIterator<Item = NativeId>,
) -> Result<(), horizon_store::Error> {
    let mut used = BTreeSet::new();
    for id in observed
        .into_iter()
        .chain(before)
        .chain(after)
        .chain(operation)
    {
        if id == [0; 16] || !used.insert(id) {
            return Err(horizon_store::Error::Rejected);
        }
    }
    Ok(())
}

/// Exact producer context and the fresh confirmation IDs on both sides of
/// the native CAS. The catalogue must be operator-enrolled, not supplied by
/// the regional caller. Other source authority is still independently held.
pub struct PolicyPublication<'a> {
    pub fence: &'a Fence,
    pub current: &'a Snapshot,
    pub commit_id: NativeId,
    pub producer: &'a [u8; 32],
    pub catalogue: &'a Store,
    pub evidence: &'a CatalogueEvidence<'a>,
    pub placement_registry: &'a Registry,
    pub placement: PlacementFence<'a>,
    pub before: &'a BTreeMap<AppKey, NativeId>,
    pub after: &'a BTreeMap<AppKey, NativeId>,
    pub clock: &'a dyn Fn() -> Option<u64>,
    pub authorized: &'a dyn Fn() -> bool,
}

fn service_definition(row: &ServiceFact) -> CurrentService<'_> {
    CurrentService {
        key: &row.key,
        operations: &row.operations,
        protocol: row.protocol,
        revision: row.revision,
        max_payload_bytes: row.max_payload_bytes,
    }
}

impl VerifiedZonePolicy {
    pub fn verify(
        policy: ZonePolicy,
        destination: &ZoneKey,
        pinned_producer: &[u8; 32],
        revision: NonZeroU64,
        validity: Validity,
        signature: &[u8],
        now: u64,
    ) -> Result<Self, Error> {
        if policy.destination() != destination {
            return Err(Error::Scope);
        }
        let payload = signing_payload(&policy, pinned_producer, revision, validity)?;
        if !validity.includes(now) {
            return Err(Error::Time);
        }
        UnparsedPublicKey::new(&ED25519, pinned_producer)
            .verify(&payload, signature)
            .map_err(|_| Error::Signature)?;
        let stamp = PolicyStamp {
            revision,
            fingerprint: Sha256::digest(payload).into(),
        };
        Ok(Self {
            policy,
            producer: *pinned_producer,
            stamp,
            validity,
        })
    }

    pub fn is_from(&self, operator_pin: &[u8; 32]) -> bool {
        &self.producer == operator_pin
    }

    pub fn stamp(&self) -> PolicyStamp {
        self.stamp
    }

    pub fn destination(&self) -> &ZoneKey {
        self.policy.destination()
    }

    pub(crate) fn expected_zone(&self) -> Zone {
        Zone {
            key: self.destination().clone(),
            zero_id: self.policy.placement.zero.clone(),
            mini_id: self.policy.placement.mini.clone(),
        }
    }

    pub(crate) fn matches_placement(&self, placement: &ActivePlacement) -> bool {
        self.policy.matches_placement(placement)
    }

    /// Issuer subject named by the signed declaration for the exact active
    /// app deployment, not a credential or an Auth decision.
    pub fn application_subject(&self, app: &AppKey) -> Option<&Name> {
        self.policy
            .apps
            .get(app)
            .filter(|fact| fact.active)
            .map(|fact| &fact.auth_principal)
    }

    pub(crate) fn service_definition(&self, key: &ServiceKey) -> Option<CurrentService<'_>> {
        self.policy.services.get(key).map(service_definition)
    }

    /// Compare a signed original intent against this independently pinned
    /// producer's current declaration. This runs no I/O and is not an Auth
    /// decision, native publication check, transport grant or write permit.
    pub fn check_signed_intent(
        &self,
        producer: &[u8; 32],
        record: &RecordedIntent,
        signature: &[u8],
        now: u64,
    ) -> Result<(), IntentCheckError> {
        self.check_signed_intent_protocol(producer, record, signature, now)
            .map(|_| ())
    }

    /// The operation's effective protocol comes only from the same signed
    /// policy stamp checked by the intent signature, not from the caller.
    pub fn check_signed_intent_protocol(
        &self,
        producer: &[u8; 32],
        record: &RecordedIntent,
        signature: &[u8],
        now: u64,
    ) -> Result<Protocol, IntentCheckError> {
        if !self.is_from(producer) {
            return Err(IntentCheckError::Policy(Error::Signature));
        }
        if !self.is_current_at(now) {
            return Err(IntentCheckError::Policy(Error::Time));
        }
        let projected = self
            .project(&record.binding)
            .map_err(IntentCheckError::Policy)?;
        let expected_app = projected.current_app_key.ok_or(IntentCheckError::Facts(
            horizon_core::advisory::Denial::ApplicationIdentity,
        ))?;
        intent_signature::verify(record, self.stamp, &expected_app, signature)
            .map_err(IntentCheckError::Signature)?;
        let protocol = projected.service.as_ref().map(|service| service.protocol);
        evaluate_policy(
            &record.binding,
            self.policy.region_key,
            projected.with_intent(record),
            now,
        )
        .map_err(IntentCheckError::Facts)?;
        protocol.ok_or(IntentCheckError::Facts(
            horizon_core::advisory::Denial::ServiceChanged,
        ))
    }

    /// Derive one advisory projection from the verified whole-zone policy.
    /// No mutable caller facts or retained intent are accepted here.
    pub(crate) fn project(&self, intent: &IntentBinding) -> Result<PolicyProjection<'_>, Error> {
        let requested = &intent.scope;
        if requested.destination != *self.destination()
            || requested.service.app.zone.tenant != requested.destination.tenant
        {
            return Err(Error::Scope);
        }
        let index = selector(requested);
        let app = self
            .policy
            .apps
            .get(&requested.service.app)
            .filter(|a| a.active);
        let grant = self.policy.grants.get(&index);
        let worker = self.policy.workers.get(&(index, intent.worker.clone()));
        Ok(PolicyProjection {
            current_app_key: app.map(|app| app.verifying_key),
            destination: self.destination(),
            current_region_key: Some(self.policy.region_key),
            service: self.service_definition(&requested.service),
            grant: grant.map(|v| CurrentGrant {
                scope: &v.scope,
                revision: v.revision,
                active: v.active,
            }),
            worker: worker.map(|v| CurrentWorker {
                scope: &v.scope,
                workflow_revision: v.workflow_revision,
                worker: &v.worker,
                ready: v.ready,
            }),
        })
    }
    /// Publish to the existing native fence, not another policy store.
    /// An independently authorized producer must still hold the exact scope.
    pub fn publish_while(&self, p: PolicyPublication<'_>) -> Result<u64, horizon_store::Error> {
        if !self.is_from(p.producer) {
            return Err(horizon_store::Error::Scope);
        }
        p.placement_registry
            .check_active_origin(p.placement.evidence)?;
        if !self.policy.matches_placement(p.placement.evidence)
            || !self.policy.matches_catalogue(p.evidence)
        {
            return Err(horizon_store::Error::Rejected);
        }
        p.evidence
            .validate_publication_plan(p.catalogue, p.commit_id, p.before, p.after)?;
        p.placement.validate_ids(
            std::iter::once(p.commit_id)
                .chain(p.before.values().copied())
                .chain(p.after.values().copied())
                .chain(p.evidence.observation_ids()),
        )?;
        let open = publication_window(self.validity, p.clock, p.authorized);
        let guarded = two_phase_guard(&open, |index| {
            let ids = [p.before, p.after][index];
            p.placement.confirm(p.placement_registry, index, &open)
                && p.evidence.confirm(p.catalogue, ids, &open).is_ok()
        });
        p.fence.publish_stamp_while(
            p.commit_id,
            p.current,
            self.destination(),
            self.stamp,
            &guarded,
        )
    }

    pub fn is_current_at(&self, time: u64) -> bool {
        self.validity.includes(time)
    }
}

pub(crate) fn two_phase_guard<'a>(
    open: &'a dyn Fn() -> bool,
    confirm: impl Fn(usize) -> bool + 'a,
) -> impl Fn() -> bool + 'a {
    let phase = std::cell::Cell::new(0);
    move || {
        let current = phase.get();
        if current >= 2 || !open() {
            phase.set(2);
            return false;
        }
        phase.set(current + 1);
        let ok = confirm(current) && open();
        if !ok {
            phase.set(2);
        }
        ok
    }
}

fn publication_window<'a>(
    validity: Validity,
    clock: &'a dyn Fn() -> Option<u64>,
    authorized: &'a dyn Fn() -> bool,
) -> impl Fn() -> bool + 'a {
    let previous = std::cell::Cell::new(validity.starts_at);
    let closed = std::cell::Cell::new(false);
    move || {
        if closed.get() {
            return false;
        }
        let open = authorized()
            && clock().is_some_and(|time| {
                if !validity.includes(time) || time < previous.get() {
                    return false;
                }
                previous.set(time);
                true
            });
        closed.set(!open);
        open
    }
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
            auth_principal: name(label),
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
            placement: PlacementFact {
                zero: name("zero-one"),
                mini: name("mini-one"),
                revision: 1,
            },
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
    fn current_policy_checks_app_possession_and_exact_service_grant_workflow() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let producer = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
        let app = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let pin = producer.public_key().as_ref().try_into().unwrap();
        let key = app.public_key().as_ref().try_into().unwrap();
        let mut input = fixture();
        input.apps[0].verifying_key = key;
        let scope = input.grants[0].scope.clone();
        let dest = input.destination.clone();
        let policy = ZonePolicy::new(input).unwrap();
        let rev = NonZeroU64::MIN;
        let validity = Validity {
            starts_at: 90,
            ends_before: 130,
        };
        let proof = producer.sign(&signing_payload(&policy, &pin, rev, validity).unwrap());
        let verified =
            VerifiedZonePolicy::verify(policy, &dest, &pin, rev, validity, proof.as_ref(), 100)
                .unwrap();
        let mut record = RecordedIntent {
            binding: IntentBinding {
                scope,
                intent_nonce: [3; 16],
                payload_sha256: [4; 32],
                catalogue_revision: 2,
                grant_revision: 3,
                workflow_revision: 4,
                worker: name("one"),
            },
            app_key: key,
            created_at_seconds: 100,
            payload_bytes: 32,
            eligible: true,
        };
        assert_eq!(
            verified.application_subject(&record.binding.scope.service.app),
            Some(&name("shop"))
        );
        let mut wrong = record.binding.scope.service.app.clone();
        wrong.deployment = name("foreign-deployment");
        assert_eq!(verified.application_subject(&wrong), None);
        let stamp = verified.stamp();
        let sign = |record: &RecordedIntent| {
            app.sign(&intent_signature::signing_payload(record, stamp).unwrap())
        };
        assert_eq!(
            verified.check_signed_intent_protocol(&pin, &record, sign(&record).as_ref(), 100),
            Ok(Protocol::Http)
        );
        assert_eq!(
            verified.check_signed_intent(&[1; 32], &record, sign(&record).as_ref(), 100),
            Err(IntentCheckError::Policy(Error::Signature))
        );
        assert_eq!(
            verified.check_signed_intent(&pin, &record, sign(&record).as_ref(), 130),
            Err(IntentCheckError::Policy(Error::Time))
        );
        record.binding.grant_revision += 1;
        assert_eq!(
            verified.check_signed_intent(&pin, &record, sign(&record).as_ref(), 100),
            Err(IntentCheckError::Facts(
                horizon_core::advisory::Denial::GrantChanged
            ))
        );
    }

    #[test]
    fn placement_ids_cannot_be_reused_anywhere_in_publication() {
        let observed = [[1; 16], [2; 16]];
        let before = [[3; 16], [4; 16]];
        let after = [[5; 16], [6; 16]];
        assert!(distinct_placement_ids(observed, before, after, [[7; 16]]).is_ok());
        for reused in 0..=6 {
            assert_eq!(
                distinct_placement_ids(observed, before, after, [[reused; 16]]),
                Err(horizon_store::Error::Rejected)
            );
        }
        assert!(distinct_placement_ids(observed, before, before, [[7; 16]]).is_err());
    }

    #[test]
    fn zone_placement_is_exact_and_committed_separately_from_enrollment_revision() {
        let policy = ZonePolicy::new(fixture()).unwrap();
        let mut zone = Zone {
            key: policy.destination().clone(),
            zero_id: name("zero-one"),
            mini_id: name("mini-one"),
        };
        assert!(policy.matches_registry_fact(&zone, 1));
        assert!(!policy.matches_registry_fact(&zone, 2));
        zone.key.tenant = name("other");
        assert!(!policy.matches_registry_fact(&zone, 1));
        zone.key = policy.destination().clone();
        zone.zero_id = name("zero-two");
        assert!(!policy.matches_registry_fact(&zone, 1));
        for changed in [
            PlacementFact {
                zero: name("zero-two"),
                mini: name("mini-one"),
                revision: 1,
            },
            PlacementFact {
                zero: name("zero-one"),
                mini: name("mini-two"),
                revision: 1,
            },
            PlacementFact {
                zero: name("zero-one"),
                mini: name("mini-one"),
                revision: 2,
            },
        ] {
            let mut facts = fixture();
            facts.placement = changed;
            assert_ne!(
                ZonePolicy::new(facts).unwrap().fingerprint(),
                policy.fingerprint()
            );
        }
        let mut invalid = fixture();
        invalid.placement.revision = 0;
        assert_eq!(ZonePolicy::new(invalid).err(), Some(Error::Shape));
    }

    #[test]
    fn publication_observes_catalogue_at_both_boundaries_and_never_reopens() {
        let changed = std::cell::Cell::new(false);
        let phases = std::cell::RefCell::new(Vec::new());
        let window = two_phase_guard(&|| true, |index| {
            phases.borrow_mut().push(index);
            !changed.get()
        });
        assert!(window());
        changed.set(true);
        assert!(!window());
        changed.set(false);
        assert!(!window());
        assert_eq!(*phases.borrow(), [0, 1]);
        let first_refused = two_phase_guard(&|| true, |index| {
            assert_eq!(index, 0);
            false
        });
        assert!(!first_refused());
        assert!(!first_refused());
    }

    #[test]
    fn signed_catalogue_comparison_rejects_missing_apps_or_changed_services() {
        let source = fixture();
        let service = &source.services[0];
        let (key, operations, protocol, revision, max_payload_bytes) = (
            &service.key,
            &service.operations,
            service.protocol,
            service.revision,
            service.max_payload_bytes,
        );
        let policy = ZonePolicy::new(fixture()).unwrap();
        let mut apps = source.apps.iter().map(|fact| &fact.app).collect::<Vec<_>>();
        apps.sort();
        assert!(policy.matches_coverage(&source.destination.tenant, apps.iter().copied()));
        assert!(!policy.matches_coverage(&source.destination.tenant, apps.iter().take(1).copied()));
        assert!(!policy.matches_coverage(&name("foreign"), apps.iter().copied()));
        let current = || CurrentService {
            key,
            operations,
            protocol,
            revision,
            max_payload_bytes,
        };
        assert!(policy.matches_services(std::iter::once(current())));
        assert!(!policy.matches_services(std::iter::empty()));
        assert!(!policy.matches_services([current(), current()].into_iter()));
        assert!(!policy.matches_services(std::iter::once(CurrentService {
            revision: revision + 1,
            ..current()
        })));
        assert!(!policy.matches_services(std::iter::once(CurrentService {
            max_payload_bytes: max_payload_bytes + 1,
            ..current()
        })));
    }

    #[test]
    fn a_signed_publication_window_never_reopens_after_expiry_or_clock_regression() {
        let now = std::cell::Cell::new(Some(60));
        let clock = || now.get();
        let validity = Validity {
            starts_at: 50,
            ends_before: 70,
        };
        let attempt = publication_window(validity, &clock, &|| true);
        assert!(attempt());
        now.set(Some(59));
        assert!(!attempt());
        now.set(Some(65));
        assert!(!attempt());
        let next = publication_window(validity, &clock, &|| true);
        assert!(next());
        now.set(Some(70));
        assert!(!next());
        now.set(Some(69));
        assert!(!next());
    }

    #[test]
    fn digest_includes_unrelated_entries_and_all_source_revisions() {
        let base = ZonePolicy::new(fixture()).unwrap().fingerprint();
        let mut facts = fixture();
        facts.apps.reverse();
        assert_eq!(ZonePolicy::new(facts).unwrap().fingerprint(), base);
        let mut different_subject = fixture();
        different_subject.apps[0].auth_principal = name("another-principal");
        assert_ne!(
            ZonePolicy::new(different_subject).unwrap().fingerprint(),
            base
        );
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

    #[test]
    fn producer_signature_commits_every_fact_scope_revision_and_expiry() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let producer = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
        let pin = producer.public_key().as_ref().try_into().unwrap();
        let policy = |facts| ZonePolicy::new(facts).unwrap();
        let destination = fixture().destination;
        let rev = NonZeroU64::new(3).unwrap();
        let validity = Validity {
            starts_at: 50,
            ends_before: 70,
        };
        let payload = signing_payload(&policy(fixture()), &pin, rev, validity).unwrap();
        let signed = producer.sign(&payload);
        let verify = |facts, zone, signer, version, expiry, at| {
            VerifiedZonePolicy::verify(
                policy(facts),
                zone,
                signer,
                version,
                expiry,
                signed.as_ref(),
                at,
            )
        };
        let good = verify(fixture(), &destination, &pin, rev, validity, 50).unwrap();
        assert!(good.is_from(&pin));
        assert!(!good.is_from(&[39; 32]));
        assert!(good.is_current_at(69));
        assert!(!good.is_current_at(70));
        assert_eq!(good.stamp().revision, rev);
        assert_eq!(good.destination(), &destination);
        let mut changed = fixture();
        changed.apps[1].active = false;
        assert!(matches!(
            verify(changed, &destination, &pin, rev, validity, 50),
            Err(Error::Signature)
        ));
        let wrong = ZoneKey {
            zone: name("other"),
            ..destination.clone()
        };
        assert!(matches!(
            verify(fixture(), &wrong, &pin, rev, validity, 50),
            Err(Error::Scope)
        ));
        assert!(matches!(
            verify(fixture(), &destination, &[39; 32], rev, validity, 50),
            Err(Error::Signature)
        ));
        assert!(matches!(
            verify(fixture(), &destination, &[1; 32], rev, validity, 50),
            Err(Error::Shape)
        ));
        assert!(matches!(
            verify(fixture(), &destination, &pin, NonZeroU64::MIN, validity, 50),
            Err(Error::Signature)
        ));
        assert!(matches!(
            verify(
                fixture(),
                &destination,
                &pin,
                rev,
                Validity {
                    ends_before: 80,
                    ..validity
                },
                50
            ),
            Err(Error::Signature)
        ));
        assert!(matches!(
            verify(fixture(), &destination, &pin, rev, validity, 70),
            Err(Error::Time)
        ));
    }

    fn checked_policy(facts: ZoneFacts) -> VerifiedZonePolicy {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
        let pin = signer.public_key().as_ref().try_into().unwrap();
        let policy = ZonePolicy::new(facts).unwrap();
        let zone = policy.destination().clone();
        let version = NonZeroU64::MIN;
        let window = Validity {
            starts_at: 50,
            ends_before: 70,
        };
        let payload = signing_payload(&policy, &pin, version, window).unwrap();
        VerifiedZonePolicy::verify(
            policy,
            &zone,
            &pin,
            version,
            window,
            signer.sign(&payload).as_ref(),
            55,
        )
        .unwrap()
    }

    #[test]
    fn projection_selects_exact_worker_and_unmodified_advisory_kernel() {
        use horizon_core::advisory::{evaluate_policy, Denial, RecordedIntent};
        let facts = fixture();
        let intent = IntentBinding {
            scope: facts.grants[0].scope.clone(),
            catalogue_revision: 2,
            grant_revision: 3,
            workflow_revision: 4,
            payload_sha256: [5; 32],
            intent_nonce: [6; 16],
            worker: name("one"),
        };
        let evaluate = |source: ZoneFacts, selected: &IntentBinding| {
            let checked = checked_policy(source);
            let retained = RecordedIntent {
                binding: selected.clone(),
                app_key: [2; 32],
                created_at_seconds: 53,
                payload_bytes: 32,
                eligible: true,
            };
            evaluate_policy(
                selected,
                [1; 32],
                checked.project(selected).unwrap().with_intent(&retained),
                55,
            )
        };
        assert!(evaluate(facts, &intent).is_ok());
        let mut offline = fixture();
        offline.workers[0].ready = false;
        assert_eq!(evaluate(offline, &intent), Err(Denial::WorkerNotReady));
        let mut wrong_worker = intent.clone();
        wrong_worker.worker = name("other");
        assert_eq!(
            evaluate(fixture(), &wrong_worker),
            Err(Denial::WorkerChanged)
        );
        let mut revoked = fixture();
        revoked.grants[0].active = false;
        assert_eq!(evaluate(revoked, &intent), Err(Denial::GrantChanged));
        let mut inactive = fixture();
        inactive.apps[0].active = false;
        assert_eq!(
            evaluate(inactive, &intent),
            Err(Denial::ApplicationIdentity)
        );
        let mut wrong_zone = intent;
        wrong_zone.scope.destination.zone = name("EU3");
        assert!(matches!(
            checked_policy(fixture()).project(&wrong_zone),
            Err(Error::Scope)
        ));
    }
}
