//! Complete, locally approved route metadata. This does not enforce HTTP
//! stream limits, check application authorization, or open a listener.
use horizon_core::{
    catalogue::{Name, ServiceKey},
    gateway::{DomainBinding, GatewaySnapshot, RouteSpec, RouteState},
    gateway_fence::MAX_FENCE_PATH,
};
use ring::digest::{Context, SHA256};
use std::time::{Duration, Instant};

const CONFIG_DOMAIN: &[u8; 8] = b"HZGCFG01";
const MAX_SNAPSHOT_AGE_MS: u64 = 1_000;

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
    pub(crate) authority: [u8; 32],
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
            authority: *pinned_approval_key,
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
#[derive(Clone)]
pub struct PublishedConfig<'a> {
    approved: &'a RouteManifest,
    digest: [u8; 32],
    domain: DomainBinding,
    registry_revision: u64,
    checked_at_ms: u64,
    checked_clock: Instant,
}

impl PublishedConfig<'_> {
    pub fn manifest(&self) -> &RouteManifest {
        self.approved
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn registry_revision(&self) -> u64 {
        self.registry_revision
    }

    /// Tight readback window for local advisory use only; a packet sent
    /// later still requires separate live authority and revocation fencing.
    pub fn gateway_snapshot(&self, now_ms: u64) -> Result<GatewaySnapshot, Error> {
        if self.checked_clock.elapsed() > Duration::from_millis(MAX_SNAPSHOT_AGE_MS)
            || now_ms
                .checked_sub(self.checked_at_ms)
                .is_none_or(|age| age > MAX_SNAPSHOT_AGE_MS)
            || now_ms >= self.domain.verified_until_ms
            || now_ms >= self.approved.route.expires_at_ms
        {
            return Err(Error::NotCurrent);
        }
        GatewaySnapshot::new(
            std::slice::from_ref(&self.domain),
            std::slice::from_ref(&self.approved.route),
        )
        .map_err(|_| Error::InvalidConfig)
    }
}

impl<'a> ApprovedManifest<'a> {
    pub(crate) fn at_native_fence(
        &self,
        stored: &horizon_store::gateway_registry::StoredFence,
        window: &crate::gateway_admin::NativeReadWindow,
    ) -> Result<PublishedConfig<'a>, Error> {
        window.current_time().map_err(|_| Error::NotCurrent)?;
        self.at_observed_fence(
            stored.state(),
            window.start_time_ms(),
            window.started_clock(),
        )
    }

    #[cfg(test)]
    fn at_fence(
        &self,
        fence: &horizon_core::gateway_fence::GatewayFence,
        now_ms: u64,
    ) -> Result<PublishedConfig<'a>, Error> {
        self.at_observed_fence(fence, now_ms, Instant::now())
    }

    fn at_observed_fence(
        &self,
        fence: &horizon_core::gateway_fence::GatewayFence,
        now_ms: u64,
        checked_clock: Instant,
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
            digest: self.digest,
            domain: DomainBinding {
                host: claim.host.clone(),
                owner: claim.owner.clone(),
                revision: claim.proof_revision,
                verified_until_ms: claim.verified_until_ms,
            },
            registry_revision: claim.revision,
            checked_at_ms: now_ms,
            checked_clock,
        })
    }
}

#[cfg(test)]
pub(crate) fn fixture_publication(config: &RouteManifest, now_ms: u64) -> PublishedConfig<'_> {
    use horizon_core::gateway_fence::{GatewayFence, RouteKey};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let key = Ed25519KeyPair::from_seed_unchecked(&[89; 32]).unwrap();
    let record = config.approval_record().unwrap();
    let approval = ApprovedManifest::verify(
        config,
        key.public_key().as_ref().try_into().unwrap(),
        key.sign(&record).as_ref(),
    )
    .unwrap();
    let route = &config.route;
    let fence = GatewayFence::reserve(
        route.request.host.clone(),
        route.owner.clone(),
        1,
        route.expires_at_ms,
        now_ms,
    )
    .unwrap()
    .publish(
        RouteKey {
            method: route.request.method,
            path: route.request.path.clone(),
        },
        route.revision,
        approval.digest(),
        now_ms,
    )
    .unwrap();
    approval.at_fence(&fence, now_ms).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{
        catalogue::{AppKey, Protocol, ZoneKey},
        gateway::{PublicHost, PublicMethod, PublicPath, RequestKey},
        gateway_fence::{GatewayFence, RouteKey},
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn name(input: &str) -> Name {
        Name::parse(input).unwrap()
    }

    fn manifest() -> RouteManifest {
        let owner = name("a");
        RouteManifest {
            route: RouteSpec {
                request: RequestKey {
                    host: PublicHost::parse("shop.example.test").unwrap(),
                    path: PublicPath::parse("/items").unwrap(),
                    method: PublicMethod::Get,
                },
                owner: owner.clone(),
                revision: 1,
                state: RouteState::Published,
                expires_at_ms: 80,
                ingress: name("edge-one"),
                protocol: Protocol::Http,
                service_revision: 3,
                primary: ServiceKey {
                    app: AppKey {
                        zone: ZoneKey {
                            tenant: owner,
                            zone: name("eu"),
                        },
                        app: name("shop"),
                        deployment: name("one"),
                    },
                    service: name("items"),
                },
                read_replicas: vec![],
                max_body_bytes: 128,
            },
            exposure: Exposure::AppAuthenticated {
                policy: name("customers"),
            },
            limits: Limits {
                header_bytes: 512,
                timeout_ms: 1_000,
                in_flight: 8,
                requests_per_minute: 120,
            },
        }
    }

    fn signer() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[202; 32]).unwrap()
    }

    #[test]
    fn signed_manifest_binds_behavior_not_just_route_name() {
        let valid = manifest();
        let key = signer();
        let pk = key.public_key().as_ref().try_into().unwrap();
        let signature = key.sign(&valid.approval_record().unwrap());
        let approved = ApprovedManifest::verify(&valid, &pk, signature.as_ref()).unwrap();
        assert_eq!(approved.digest(), valid.digest().unwrap());
        let mut other = [
            valid.clone(),
            valid.clone(),
            valid.clone(),
            valid.clone(),
            valid.clone(),
            valid.clone(),
            valid.clone(),
            valid.clone(),
            valid.clone(),
        ];
        other[0].route.ingress = name("edge-two");
        other[1].route.service_revision = 4;
        other[2].route.primary.app.zone.zone = name("us");
        other[3].limits.header_bytes += 1;
        other[4].limits.requests_per_minute += 1;
        other[5].route.max_body_bytes += 1;
        other[6].route.expires_at_ms += 1;
        other[7].exposure = Exposure::OwnerRestricted {
            policy: name("customers"),
        };
        let mut replica = valid.route.primary.clone();
        replica.app.deployment = name("separate");
        other[8].route.read_replicas.push(replica);
        for altered in other {
            assert_ne!(altered.digest().unwrap(), valid.digest().unwrap());
            assert!(matches!(
                ApprovedManifest::verify(&altered, &pk, signature.as_ref()),
                Err(Error::BadSignature)
            ));
        }
        let mut unsafe_public = valid;
        unsafe_public.route.request.method = PublicMethod::Post;
        unsafe_public.exposure = Exposure::AnonymousReadOnly;
        assert_eq!(unsafe_public.validate(), Err(Error::InvalidConfig));
    }

    #[test]
    fn exact_native_pointer_controls_readback_and_the_local_publish_gate() {
        let config = manifest();
        let key = signer();
        let pk = key.public_key().as_ref().try_into().unwrap();
        let signature = key.sign(&config.approval_record().unwrap());
        let approval = ApprovedManifest::verify(&config, &pk, signature.as_ref()).unwrap();
        let route = &config.route;
        let identity = RouteKey {
            method: route.request.method,
            path: route.request.path.clone(),
        };
        let initial =
            GatewayFence::reserve(route.request.host.clone(), route.owner.clone(), 1, 100, 10)
                .unwrap();
        let wrong = initial.publish(identity.clone(), 1, [4; 32], 10).unwrap();
        assert!(matches!(
            approval.at_fence(&wrong, 11),
            Err(Error::WrongCommitment)
        ));
        let current = initial
            .publish(identity.clone(), 1, approval.digest(), 10)
            .unwrap();
        assert_eq!(
            approval.at_fence(&current, 11).unwrap().registry_revision,
            2
        );
        assert!(matches!(
            approval.at_fence(&current, 80),
            Err(Error::NotCurrent)
        ));
        let revoked = current.revoke().unwrap();
        assert!(matches!(
            approval.at_fence(&revoked, 11),
            Err(Error::NotCurrent)
        ));
        use crate::gateway_admin::approved_pointer;
        assert!(approved_pointer(
            &pk,
            &route.owner,
            &route.request.host,
            &identity,
            &approval,
            11
        )
        .is_ok());
        assert!(approved_pointer(
            &[77; 32],
            &route.owner,
            &route.request.host,
            &identity,
            &approval,
            11
        )
        .is_err());
        assert!(approved_pointer(
            &pk,
            &name("other"),
            &route.request.host,
            &identity,
            &approval,
            11
        )
        .is_err());
        assert!(approved_pointer(
            &pk,
            &route.owner,
            &route.request.host,
            &RouteKey {
                method: PublicMethod::Head,
                ..identity.clone()
            },
            &approval,
            11
        )
        .is_err());
        assert!(approved_pointer(
            &pk,
            &route.owner,
            &route.request.host,
            &identity,
            &approval,
            80
        )
        .is_err());
    }
    #[test]
    fn readback_snapshot_never_outlives_domain_or_recency_window() {
        let mut config = manifest();
        config.route.expires_at_ms = 5_000;
        let signer = signer();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let signature = signer.sign(&config.approval_record().unwrap());
        let approved = ApprovedManifest::verify(&config, &key, signature.as_ref()).unwrap();
        let route = &config.route;
        let identity = RouteKey {
            method: route.request.method,
            path: route.request.path.clone(),
        };
        let candidate = GatewayFence::reserve(
            route.request.host.clone(),
            route.owner.clone(),
            1,
            1_500,
            10,
        )
        .unwrap()
        .publish(identity, 1, approved.digest(), 10)
        .unwrap();
        let observed = approved.at_fence(&candidate, 300).unwrap();
        assert!(observed.gateway_snapshot(299).is_err());
        assert!(observed.gateway_snapshot(1_300).is_ok());
        assert!(observed.gateway_snapshot(1_301).is_err());
        let expired_monotonic = PublishedConfig {
            checked_clock: Instant::now()
                .checked_sub(Duration::from_millis(MAX_SNAPSHOT_AGE_MS + 1))
                .unwrap(),
            ..observed
        };
        assert!(expired_monotonic.gateway_snapshot(300).is_err());
        let newer = approved.at_fence(&candidate, 1_400).unwrap();
        assert!(newer.gateway_snapshot(1_500).is_err());
    }
}
