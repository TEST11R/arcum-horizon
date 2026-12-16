//! Complete, locally approved route metadata. This does not enforce HTTP
//! stream limits, check application authorization, or open a listener.
use horizon_core::{
    catalogue::{Name, ServiceKey},
    gateway::{DomainBinding, GatewaySnapshot, RouteSpec, RouteState},
    gateway_fence::MAX_FENCE_PATH,
};
use ring::digest::{Context, SHA256};

const CONFIG_DOMAIN: &[u8; 8] = b"HZGCFG01";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Exposure {
    AnonymousReadOnly,
    AppAuthenticated { policy: Name },
    OwnerRestricted { policy: Name },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub header_bytes: u16,
    pub timeout_ms: u32,
    pub in_flight: u16,
    pub requests_per_minute: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteManifest {
    pub route: RouteSpec,
    pub exposure: Exposure,
    pub limits: Limits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidConfig,
    BadSignature,
    NotCurrent,
    WrongCommitment,
}

impl RouteManifest {
    /// Structural checks only. A syntactically valid domain is not a
    /// verified domain claim and valid budget fields do not enforce limits.
    pub fn validate(&self) -> Result<(), Error> {
        let route = &self.route;
        if route.state != RouteState::Published
            || route.request.path.as_str().len() > MAX_FENCE_PATH
            || !(1..=16 * 1024).contains(&self.limits.header_bytes)
            || !(1..=30_000).contains(&self.limits.timeout_ms)
            || !(1..=128).contains(&self.limits.in_flight)
            || !(1..=10_000).contains(&self.limits.requests_per_minute)
            || (matches!(self.exposure, Exposure::AnonymousReadOnly)
                && !route.request.method.read_candidate_only())
        {
            return Err(Error::InvalidConfig);
        }
        let structural_binding = DomainBinding {
            host: route.request.host.clone(),
            owner: route.owner.clone(),
            revision: 1,
            verified_until_ms: route.expires_at_ms,
        };
        GatewaySnapshot::new(&[structural_binding], std::slice::from_ref(route))
            .map(|_| ())
            .map_err(|_| Error::InvalidConfig)
    }
    /// Bind every selectable route field and operational limit, not an
    /// arbitrary serialization or a digest declared by the request.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        self.validate()?;
        let route = &self.route;
        let mut hash = Context::new(&SHA256);
        hash.update(CONFIG_DOMAIN);
        let route_key = horizon_core::gateway_fence::RouteKey {
            method: route.request.method,
            path: route.request.path.clone(),
        };
        hash.update(&crate::gateway_scope::route_scope(
            &route.owner,
            &route.request.host,
            &route_key,
        ));
        hash.update(&route.revision.to_be_bytes());
        hash.update(&route.expires_at_ms.to_be_bytes());
        field(&mut hash, route.ingress.as_str());
        // Only structurally validated Published/HTTP manifests use this domain.
        hash.update(&route.service_revision.to_be_bytes());
        service(&mut hash, &route.primary);
        hash.update(&[route.read_replicas.len() as u8]);
        for replica in &route.read_replicas {
            service(&mut hash, replica);
        }
        hash.update(&route.max_body_bytes.to_be_bytes());
        hash.update(&self.limits.header_bytes.to_be_bytes());
        hash.update(&self.limits.timeout_ms.to_be_bytes());
        hash.update(&self.limits.in_flight.to_be_bytes());
        hash.update(&self.limits.requests_per_minute.to_be_bytes());
        match &self.exposure {
            Exposure::AnonymousReadOnly => hash.update(&[1]),
            Exposure::AppAuthenticated { policy } => {
                hash.update(&[2]);
                field(&mut hash, policy.as_str());
            }
            Exposure::OwnerRestricted { policy } => {
                hash.update(&[3]);
                field(&mut hash, policy.as_str());
            }
        }
        Ok(hash.finish().as_ref().try_into().unwrap())
    }
}

fn service(hash: &mut Context, key: &ServiceKey) {
    for value in [
        &key.app.zone.tenant,
        &key.app.zone.zone,
        &key.app.app,
        &key.app.deployment,
        &key.service,
    ] {
        field(hash, value.as_str());
    }
}

fn field(hash: &mut Context, value: &str) {
    hash.update(&(value.len() as u16).to_be_bytes());
    hash.update(value.as_bytes());
}

const APPROVAL_DOMAIN: &[u8; 8] = b"HZGAPR01";
pub const APPROVAL_LEN: usize = 40;

impl RouteManifest {
    /// Exact record for a separately provisioned route-configuration approver.
    pub fn approval_record(&self) -> Result<[u8; APPROVAL_LEN], Error> {
        let mut record = [0; APPROVAL_LEN];
        record[..8].copy_from_slice(APPROVAL_DOMAIN);
        record[8..].copy_from_slice(&self.digest()?);
        Ok(record)
    }
}

/// Signature evidence only. It does not prove a current native publication,
/// domain ownership, backend readiness or application access.
pub struct ApprovedManifest<'a> {
    manifest: &'a RouteManifest,
    digest: [u8; 32],
}

impl<'a> ApprovedManifest<'a> {
    pub fn verify(
        manifest: &'a RouteManifest,
        pinned_approval_key: &[u8; 32],
        signature: &[u8],
    ) -> Result<Self, Error> {
        let record = manifest.approval_record()?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pinned_approval_key)
            .verify(&record, signature)
            .map_err(|_| Error::BadSignature)?;
        Ok(Self {
            manifest,
            digest: record[8..].try_into().unwrap(),
        })
    }

    pub fn manifest(&self) -> &'a RouteManifest {
        self.manifest
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// A readback observation, not a bearer capability. The caller must use an
/// independently authorized, fresh native read immediately before relying
/// on it, and must still check transport policy, health and application access.
pub struct PublishedConfig<'a> {
    pub approved: &'a RouteManifest,
    pub registry_revision: u64,
    pub checked_at_ms: u64,
}

impl<'a> ApprovedManifest<'a> {
    pub fn at_native_fence(
        &self,
        stored: &horizon_store::gateway_registry::StoredFence,
        now_ms: u64,
    ) -> Result<PublishedConfig<'a>, Error> {
        self.at_fence(stored.state(), now_ms)
    }

    fn at_fence(
        &self,
        fence: &horizon_core::gateway_fence::GatewayFence,
        now_ms: u64,
    ) -> Result<PublishedConfig<'a>, Error> {
        let route = &self.manifest.route;
        let claim = fence.claim();
        if claim.host != route.request.host
            || claim.owner != route.owner
            || now_ms >= route.expires_at_ms
        {
            return Err(Error::NotCurrent);
        }
        let key = horizon_core::gateway_fence::RouteKey {
            method: route.request.method,
            path: route.request.path.clone(),
        };
        let committed = fence.active_route(&key, now_ms).ok_or(Error::NotCurrent)?;
        if committed.revision != route.revision || committed.config_digest != self.digest {
            return Err(Error::WrongCommitment);
        }
        Ok(PublishedConfig {
            approved: self.manifest,
            registry_revision: claim.revision,
            checked_at_ms: now_ms,
        })
    }
}
