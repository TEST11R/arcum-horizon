#![forbid(unsafe_code)]
//! Central workforce checks and scoped accounting. No signer, installer,
//! transport, destination permit or worker execution path is present.
pub mod accounting;
pub mod heartbeat;
pub mod placement;
pub mod service_auth;
use horizon_core::{
    catalogue::{Family, Name, WorkerDefinition},
    workforce::{assess, Approval, Denial, Lease, Observation, Scope, Worker},
};
use mh_release::{verify_signed, SignedRelease};
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ED25519},
};
use std::time::Duration;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRecord,
    Package,
    OwnerSignature,
    WorkerIdentity,
    Placement,
    Storage,
    MutationUnknown,
    Authorization,
    Clock,
    StaleApproval,
    Budget,
    Ineligible(Denial),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub concurrent: u16,
    pub wall_ms: u64,
    pub memory_bytes: u64,
    pub output_bytes: u64,
}

impl Budget {
    fn valid(self) -> bool {
        self.concurrent != 0
            && self.wall_ms != 0
            && self.memory_bytes != 0
            && self.output_bytes != 0
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            concurrent: self.concurrent.min(other.concurrent).min(3),
            wall_ms: self.wall_ms.min(other.wall_ms),
            memory_bytes: self.memory_bytes.min(other.memory_bytes),
            output_bytes: self.output_bytes.min(other.output_bytes),
        }
    }
}

/// Independent release and scoped owner pins from trusted configuration.
/// The revision and revocation state must be current authoritative inputs.
pub struct Authority<'a> {
    pub enrollment: heartbeat::Enrollment<'a>,
    pub release_der: &'a [u8],
    pub owner_key: &'a [u8; 32],
    pub current_revision: u64,
    pub revoked: bool,
    pub local_limit: Budget,
}

pub struct OwnerRecord<'a> {
    pub scope: &'a Scope,
    pub revision: u64,
    pub valid_from: u64,
    pub expires: u64,
    pub limit: Budget,
}

fn field(dst: &mut Vec<u8>, value: &str) {
    // Name and all canonical enum labels are bounded to 128 ASCII bytes.
    dst.push(value.len() as u8);
    dst.extend_from_slice(value.as_bytes());
}

/// Exact detached signing input. Issuers independently vet the definition,
/// release key, scope, time window and limits before signing.
pub fn signing_payload(
    record: &OwnerRecord<'_>,
    definition: &WorkerDefinition,
    release_der: &[u8],
) -> Result<Vec<u8>, Error> {
    let scope = record.scope;
    if record.revision > i64::MAX as u64
        || record.revision == 0
        || record.valid_from >= record.expires
        || !record.limit.valid()
        || release_der.is_empty()
        || scope.external
        || definition.key.family != Family::Arcum
        || definition.artifact_digest != scope.package
        || scope.package == [0; 32]
        || !scope.workload.compatible(definition.rank)
        || !definition.capabilities.contains(&scope.capability)
        || definition.capabilities.len() > u16::MAX as usize
    {
        return Err(Error::InvalidRecord);
    }
    let mut bytes = b"HZWORK01".to_vec();
    bytes.extend_from_slice(digest(&SHA256, release_der).as_ref());
    bytes.extend_from_slice(&scope.package);
    for name in [
        &definition.key.kind,
        &definition.key.version,
        &scope.app.zone.tenant,
        &scope.app.zone.zone,
        &scope.app.app,
        &scope.app.deployment,
        &scope.worker,
        &scope.capability,
    ] {
        field(&mut bytes, name.as_str());
    }
    field(&mut bytes, definition.rank.label());
    field(&mut bytes, scope.workload.legacy_label());
    bytes.extend_from_slice(&(definition.capabilities.len() as u16).to_be_bytes());
    for capability in &definition.capabilities {
        field(&mut bytes, capability.as_str());
    }
    for n in [
        record.revision,
        record.valid_from,
        record.expires,
        u64::from(record.limit.concurrent),
        record.limit.wall_ms,
        record.limit.memory_bytes,
        record.limit.output_bytes,
    ] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    Ok(bytes)
}

/// The requested scope comes from the current application request, never
/// inferred from the signed owner's scope. The caller supplies current
/// Auth/session evidence and complete worker state independently.
pub struct Request<'a> {
    pub scope: &'a Scope,
    pub worker: &'a Worker<'a>,
    pub leases: &'a [Lease<'a>],
    pub existing: Option<&'a Name>,
    pub requested: Budget,
}

pub struct Evidence<'a> {
    pub release: &'a SignedRelease,
    pub artifact: &'a [u8],
    pub owner: &'a OwnerRecord<'a>,
    pub signature: &'a [u8],
}

#[derive(Debug, Eq, PartialEq)]
pub struct Preview {
    pub observation: Observation,
    pub ceiling: Budget,
}

/// Exact bytes committed by the trusted approval registrar. The key is
/// part of the commitment so a custody rotation cannot reuse an old fence.
pub fn commitment(
    record: &OwnerRecord<'_>,
    definition: &WorkerDefinition,
    authority: &Authority<'_>,
    signature: &[u8],
) -> Result<[u8; 32], Error> {
    let payload = signing_payload(record, definition, authority.release_der)?;
    UnparsedPublicKey::new(&ED25519, authority.owner_key)
        .verify(&payload, signature)
        .map_err(|_| Error::OwnerSignature)?;
    let mut hash = ring::digest::Context::new(&SHA256);
    hash.update(b"HZWFNC01");
    hash.update(authority.owner_key);
    hash.update(&payload);
    Ok(hash.finish().as_ref().try_into().expect("SHA-256 length"))
}

/// A credential holder supplies distinct proof material for both Auth POSTs.
/// Never log or persist these fields.
pub struct Credentials<'a> {
    pub client: &'a horizon_auth::Client,
    pub principal: &'a Name,
    pub token: &'a str,
    pub proofs: horizon_auth::Proofs<'a>,
}

fn request_digest(approval: [u8; 32], principal: &Name, request: &Request<'_>) -> [u8; 32] {
    let mut bytes = b"HZWREQ01".to_vec();
    bytes.extend_from_slice(&approval);
    field(&mut bytes, principal.as_str());
    match request.existing {
        Some(id) => field(&mut bytes, id.as_str()),
        None => bytes.push(0),
    }
    let b = request.requested;
    for n in [
        u64::from(b.concurrent),
        b.wall_ms,
        b.memory_bytes,
        b.output_bytes,
    ] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    digest(&SHA256, &bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

/// Compute the one-shot preview Auth resource from the independently pinned
/// worker enrollment and the exact heartbeat timestamp used for admission.
pub fn preview_resource(
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
    principal: &Name,
) -> Result<[u8; 32], Error> {
    if request.scope != evidence.owner.scope
        || request.worker.id != &request.scope.worker
        || request.worker.zone != &request.scope.app.zone
    {
        return Err(Error::WorkerIdentity);
    }
    let approval = commitment(
        evidence.owner,
        request.worker.definition,
        authority,
        evidence.signature,
    )?;
    let worker = heartbeat::expected(authority, request.worker)?;
    Ok(preview_digest(approval, principal, request, worker))
}

fn preview_digest(
    approval: [u8; 32],
    principal: &Name,
    request: &Request<'_>,
    worker: horizon_store::worker_approval::worker::ExpectedWorker,
) -> [u8; 32] {
    let mut hash = ring::digest::Context::new(&SHA256);
    hash.update(b"HZWPV002");
    hash.update(&request_digest(approval, principal, request));
    hash.update(&worker.identity);
    hash.update(&worker.signed_at.to_be_bytes());
    hash.finish().as_ref().try_into().expect("SHA-256 length")
}

/// A failed authorization, stale observation or backward clock closes this
/// operation permanently. A subsequent clock reading cannot revive it.
struct LiveGuard {
    last: std::cell::Cell<Duration>,
    denied: std::cell::Cell<bool>,
}

impl LiveGuard {
    fn new(now: Duration) -> Self {
        Self {
            last: std::cell::Cell::new(now),
            denied: std::cell::Cell::new(false),
        }
    }
    fn check(&self, now: Result<Duration, Error>, valid: impl FnOnce(Duration) -> bool) -> bool {
        if self.denied.get() {
            return false;
        }
        let ok = now.is_ok_and(|current| {
            if current < self.last.get() || !valid(current) {
                return false;
            }
            self.last.set(current);
            true
        });
        if !ok {
            self.denied.set(true);
        }
        ok
    }
}

fn wall() -> Result<Duration, Error> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Clock)
}

/// Require live Arcum Auth before accessing the approval table. This is
/// a read-only observation, never permission to assign or execute.
pub fn preview_current(
    registry: &horizon_store::worker_approval::Registry,
    ids: [[u8; 16]; 4],
    placement: &placement::PlacementChecks<'_>,
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
    credentials: Credentials<'_>,
) -> Result<Preview, Error> {
    placement.validate(&ids)?;
    let expected_worker = heartbeat::expected(authority, request.worker)?;
    let mut decision = None;
    let result = checked_read(authority, evidence, request, wall, |digest, admitted| {
        let resource = preview_digest(digest, credentials.principal, request, expected_worker);
        let permission = credentials
            .client
            .workforce_authorize(
                credentials.token,
                credentials.principal,
                &request.scope.app.zone.tenant,
                (horizon_auth::WorkforceAction::Preview, resource),
                credentials.proofs,
            )
            .map_err(|_| Error::Authorization)?;
        let guard = LiveGuard::new(admitted);
        let allowed = || {
            guard.check(wall(), |now| {
                permission.is_unexpired() && evaluate(now, authority, evidence, request).is_ok()
            })
        };
        let expected_zone = authority.enrollment.zone;
        let before = placement.before(expected_zone, &allowed)?;
        let fence = registry
            .read_while([ids[0], ids[1]], request.scope, &allowed)
            .map_err(|_| Error::Storage)?;
        let worker = registry
            .worker_while(
                [ids[2], ids[3]],
                request.worker.zone,
                request.worker.id,
                &allowed,
            )
            .map_err(|_| Error::Storage)?
            .ok_or(Error::WorkerIdentity)?;
        if !worker.matches(expected_worker) {
            return Err(Error::WorkerIdentity);
        }
        placement::finish(
            (),
            placement.unchanged(expected_zone, &before, &allowed),
            false,
        )?;
        if !allowed() {
            return Err(Error::Authorization);
        }
        decision = Some(permission);
        Ok(fence.is_some_and(|row| row.matches_active(evidence.owner.revision, &digest)))
    })?;
    if !decision.is_some_and(|d| d.is_unexpired()) {
        return Err(Error::Authorization);
    }
    Ok(result)
}

fn verify_package(
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
) -> Result<(), Error> {
    if evidence.artifact.is_empty()
        || evidence.release.version.as_str() != request.worker.definition.key.version.as_str()
        || digest(&SHA256, evidence.artifact).as_ref() != request.worker.definition.artifact_digest
    {
        return Err(Error::Package);
    }
    verify_signed(evidence.release, authority.release_der, evidence.artifact)
        .map_err(|_| Error::Package)?;
    Ok(())
}

fn checked_read(
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
    clock: impl Fn() -> Result<Duration, Error>,
    read: impl FnOnce([u8; 32], Duration) -> Result<bool, Error>,
) -> Result<Preview, Error> {
    let before = clock()?;
    let expected = commitment(
        evidence.owner,
        request.worker.definition,
        authority,
        evidence.signature,
    )?;
    verify_package(authority, evidence, request)?;
    let admitted = clock()?;
    if admitted < before {
        return Err(Error::Clock);
    }
    evaluate(admitted, authority, evidence, request)?;
    if !read(expected, admitted)? {
        return Err(Error::StaleApproval);
    }
    let after = clock()?;
    if after < admitted {
        return Err(Error::Clock);
    }
    evaluate(after, authority, evidence, request)
}

#[cfg(test)]
fn preview(
    now: u64,
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
) -> Result<Preview, Error> {
    checked_read(
        authority,
        evidence,
        request,
        || Ok(Duration::from_secs(now)),
        |_, _| Ok(true),
    )
}

/// One synchronous evaluation. Use a fresh authority snapshot and Unix
/// time for each check. This does not mint a reusable permission.
fn evaluate(
    observed: Duration,
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
) -> Result<Preview, Error> {
    let now = observed.as_secs();
    let record = evidence.owner;
    if authority.revoked
        || record.revision != authority.current_revision
        || now < record.valid_from
        || now >= record.expires
    {
        return Err(Error::StaleApproval);
    }
    if !horizon_core::workforce::heartbeat_current(observed, request.worker.heartbeat) {
        return Err(Error::Ineligible(Denial::Heartbeat));
    }
    let mut ceiling = record.limit.intersect(authority.local_limit);
    // One observation covers exactly one prospective or existing lease.
    if request.requested.concurrent != 1
        || !request.requested.valid()
        || request.requested.intersect(ceiling) != request.requested
    {
        return Err(Error::Budget);
    }
    let approval = Approval {
        scope: record.scope,
        valid_from: record.valid_from,
        expires: record.expires,
        revoked: authority.revoked,
        concurrency_limit: usize::from(ceiling.concurrent),
    };
    let observation = assess(
        now,
        request.scope,
        &approval,
        request.worker,
        request.leases,
        request.existing,
    )
    .map_err(Error::Ineligible)?;
    let deadline = match request.existing {
        Some(id) => request
            .leases
            .iter()
            .find(|lease| lease.id == id)
            .ok_or(Error::Ineligible(Denial::Lease))?
            .expires
            .min(record.expires),
        None => record.expires,
    };
    let remaining = Duration::from_secs(deadline).saturating_sub(observed);
    ceiling.wall_ms = ceiling
        .wall_ms
        .min(u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX));
    if request.requested.wall_ms > ceiling.wall_ms {
        return Err(Error::Budget);
    }
    Ok(Preview {
        observation,
        ceiling,
    })
}

#[cfg(test)]
mod tests;
