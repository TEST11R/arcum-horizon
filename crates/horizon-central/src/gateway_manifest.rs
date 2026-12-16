//! Complete, locally approved route metadata. This does not enforce HTTP
//! stream limits, check application authorization, or open a listener.
use horizon_core::{
    catalogue::Name,
    gateway::{DomainBinding, GatewaySnapshot, RouteSpec, RouteState},
    gateway_fence::MAX_FENCE_PATH,
};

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
}
