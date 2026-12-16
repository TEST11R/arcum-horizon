//! Pure public HTTP policy primitives. No listener, DNS, forwarding, or grants.
use crate::catalogue::{Name, Protocol, ServiceKey};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputError {
    Host,
    Path,
    Method,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicHost(String);

impl PublicHost {
    /// Require one canonical ASCII DNS spelling. TLS/HTTP adapters must not
    /// infer an authority from a URL, forwarded header, IP, or implicit port.
    pub fn parse(value: &str) -> Result<Self, InputError> {
        if value.len() < 3
            || value.len() > 253
            || !value.contains('.')
            || value.parse::<IpAddr>().is_ok()
        {
            return Err(InputError::Host);
        }
        let mut last = "";
        for label in value.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || label.starts_with("xn--")
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(InputError::Host);
            }
            last = label;
        }
        // No numeric tail/alternate IPv4 syntax, private aliases, or IDN mapping.
        if !last.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || matches!(last, "local" | "localhost")
        {
            return Err(InputError::Host);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicPath(String);

impl PublicPath {
    /// This is one exact origin-form path, not a URL parser or a prefix.
    /// Query policy belongs to a later HTTP adapter. Ambiguous spellings
    /// are denied instead of decoded or normalized by multiple components.
    pub fn parse(value: &str) -> Result<Self, InputError> {
        if value == "/" {
            return Ok(Self(value.to_owned()));
        }
        let path = value.strip_prefix('/').ok_or(InputError::Path)?;
        if value.len() > 1024
            || path.split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
                    })
            })
        {
            return Err(InputError::Path);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PublicMethod {
    Get,
    Head,
    Options,
    Post,
    Put,
    Patch,
    Delete,
}

impl PublicMethod {
    pub fn parse(value: &str) -> Result<Self, InputError> {
        Ok(match value {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "OPTIONS" => Self::Options,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            _ => return Err(InputError::Method),
        })
    }

    pub fn read_candidate_only(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

/// Exact route lookup coordinates, including the method. HEAD or OPTIONS
/// never inherit GET bindings.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RequestKey {
    pub host: PublicHost,
    pub path: PublicPath,
    pub method: PublicMethod,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteState {
    Pending,
    Published,
    Revoked,
}

/// Input to the pure policy evaluator, not proof of domain ownership.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainBinding {
    pub host: PublicHost,
    pub owner: Name,
    pub revision: u64,
    pub verified_until_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteSpec {
    pub request: RequestKey,
    pub owner: Name,
    pub revision: u64,
    pub state: RouteState,
    pub expires_at_ms: u64,
    pub ingress: Name,
    pub protocol: Protocol,
    pub service_revision: u64,
    pub primary: ServiceKey,
    pub read_replicas: Vec<ServiceKey>,
    pub max_body_bytes: u32,
}

pub const MAX_DOMAINS: usize = 256;
const MAX_ROUTES: usize = 1024;
const MAX_REPLICAS: usize = 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    InvalidSnapshot,
    Collision,
    Scope,
    NotPublished,
    WrongIngress,
    BodyTooLarge,
    AmbiguousEvidence,
    NoEligibleBackend,
}

/// Private decision snapshot supplied by future verified registry adapters.
/// It cannot publish records, verify DNS, or authorize application access.
pub struct GatewaySnapshot {
    domains: BTreeMap<PublicHost, DomainBinding>,
    routes: BTreeMap<RequestKey, RouteSpec>,
}

impl GatewaySnapshot {
    pub fn new(domains: &[DomainBinding], routes: &[RouteSpec]) -> Result<Self, RouteError> {
        if domains.len() > MAX_DOMAINS || routes.len() > MAX_ROUTES {
            return Err(RouteError::InvalidSnapshot);
        }
        let mut result = Self {
            domains: BTreeMap::new(),
            routes: BTreeMap::new(),
        };
        for domain in domains {
            if domain.revision == 0 || domain.verified_until_ms == 0 {
                return Err(RouteError::InvalidSnapshot);
            }
            if result
                .domains
                .insert(domain.host.clone(), domain.clone())
                .is_some()
            {
                return Err(RouteError::Collision);
            }
        }
        for route in routes {
            let domain = result
                .domains
                .get(&route.request.host)
                .ok_or(RouteError::Scope)?;
            validate_route(domain, route)?;
            if result
                .routes
                .insert(route.request.clone(), route.clone())
                .is_some()
            {
                return Err(RouteError::Collision);
            }
        }
        Ok(result)
    }

    pub fn inspect_exact(
        &self,
        request: &RequestKey,
        now_ms: u64,
    ) -> Result<&RouteSpec, RouteError> {
        // A missing clock value is not evidence that a publication remains
        // within either its route lifetime or the domain verification lease.
        if now_ms == 0 {
            return Err(RouteError::NotPublished);
        }
        let domain = self
            .domains
            .get(&request.host)
            .ok_or(RouteError::NotPublished)?;
        let route = self.routes.get(request).ok_or(RouteError::NotPublished)?;
        if route.state != RouteState::Published
            || now_ms >= domain.verified_until_ms
            || now_ms >= route.expires_at_ms
        {
            return Err(RouteError::NotPublished);
        }
        Ok(route)
    }
}

const MAX_HEALTH_SAMPLES: usize = 256;
const MAX_HEALTH_AGE_MS: u64 = 30_000;

/// Facts supplied by a trusted TLS/provider adapter, never values from
/// untrusted forwarding headers. No adapter is configured by this crate.
pub struct IngressFacts<'a> {
    pub verified_tls: bool,
    pub authenticated_ingress: &'a Name,
    pub tls_host: &'a PublicHost,
    pub observed_body_bytes: u64,
}

/// Observations supplied by the independent service health boundary.
/// A sample never grants application authorization or network access.
pub struct HealthSample<'a> {
    pub service: &'a ServiceKey,
    pub service_revision: u64,
    pub observed_at_ms: u64,
    pub ready: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct GatewayCandidate<'a> {
    pub destination: &'a ServiceKey,
    pub route_revision: u64,
}

impl GatewaySnapshot {
    /// Select a candidate, not permission to forward, and never execute or
    /// replay requests. Unsafe methods never pick a secondary deployment.
    pub fn candidate<'a>(
        &'a self,
        request: &RequestKey,
        ingress: IngressFacts<'_>,
        health: &[HealthSample<'_>],
        now_ms: u64,
    ) -> Result<GatewayCandidate<'a>, RouteError> {
        let route = self.inspect_exact(request, now_ms)?;
        if !ingress.verified_tls
            || ingress.tls_host != &request.host
            || ingress.authenticated_ingress != &route.ingress
        {
            return Err(RouteError::WrongIngress);
        }
        if ingress.observed_body_bytes > u64::from(route.max_body_bytes) {
            return Err(RouteError::BodyTooLarge);
        }
        if health.len() > MAX_HEALTH_SAMPLES {
            return Err(RouteError::AmbiguousEvidence);
        }
        let mut selected = None;
        for target in std::iter::once(&route.primary).chain(
            route
                .read_replicas
                .iter()
                .filter(|_| request.method.read_candidate_only()),
        ) {
            let mut reports = health.iter().filter(|sample| sample.service == target);
            let first = reports.next();
            if reports.next().is_some() {
                return Err(RouteError::AmbiguousEvidence);
            }
            if selected.is_none()
                && first.is_some_and(|sample| {
                    sample.service_revision == route.service_revision
                        && sample.ready
                        && sample.observed_at_ms != 0
                        && now_ms
                            .checked_sub(sample.observed_at_ms)
                            .is_some_and(|age| age <= MAX_HEALTH_AGE_MS)
                })
            {
                selected = Some(target);
            }
        }
        Ok(GatewayCandidate {
            destination: selected.ok_or(RouteError::NoEligibleBackend)?,
            route_revision: route.revision,
        })
    }
}

fn validate_route(domain: &DomainBinding, route: &RouteSpec) -> Result<(), RouteError> {
    if route.owner != domain.owner || route.primary.app.zone.tenant != route.owner {
        return Err(RouteError::Scope);
    }
    if route.protocol != Protocol::Http
        || route.revision == 0
        || route.expires_at_ms == 0
        || route.service_revision == 0
        || route.max_body_bytes > 65_536
        || route.read_replicas.len() > MAX_REPLICAS
    {
        return Err(RouteError::InvalidSnapshot);
    }
    let mut keys = BTreeSet::from([&route.primary]);
    for replica in &route.read_replicas {
        if replica.app.zone.tenant != route.owner
            || replica.app.app != route.primary.app.app
            || replica.service != route.primary.service
        {
            return Err(RouteError::Scope);
        }
        if !keys.insert(replica) {
            return Err(RouteError::Collision);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_must_be_one_canonical_ascii_authority() {
        assert_eq!(
            PublicHost::parse("api.example.test").unwrap().as_str(),
            "api.example.test"
        );
        for invalid in [
            "API.example.test",
            "api.example.test.",
            "api.example.test:443",
            "http://api.example.test",
            "user@api.example.test",
            ".example.test",
            "a..test",
            "-a.test",
            "a-.test",
            "127.0.0.1",
            "0x7f.1",
            "0x7f.0x1",
            "0177.0x1",
            "[::1]",
            "localhost",
            "arcum.local",
            "xn--bcher-kva.test",
            "bücher.test",
            "api.example.test\n",
            "*.example.test",
        ] {
            assert_eq!(
                PublicHost::parse(invalid),
                Err(InputError::Host),
                "{invalid}"
            );
        }
    }
    #[test]
    fn request_paths_and_methods_are_exact_and_unambiguous() {
        assert_eq!(PublicPath::parse("/").unwrap().as_str(), "/");
        assert_eq!(
            PublicPath::parse("/v1/Books-01").unwrap().as_str(),
            "/v1/Books-01"
        );
        for invalid in [
            "",
            "*",
            "https://a.test/x",
            "/a/",
            "//a",
            "/a/./b",
            "/a/../b",
            "/a%2fb",
            "/a?b",
            "/a#b",
            "/a\\b",
            "/bücher",
            "/a b",
        ] {
            assert_eq!(
                PublicPath::parse(invalid),
                Err(InputError::Path),
                "{invalid}"
            );
        }
        assert_ne!(PublicMethod::parse("GET"), PublicMethod::parse("HEAD"));
        assert_eq!(PublicMethod::parse("TRACE"), Err(InputError::Method));
        assert_eq!(PublicMethod::parse("CONNECT"), Err(InputError::Method));
        assert_eq!(PublicMethod::parse("get"), Err(InputError::Method));
        assert!(!PublicMethod::Put.read_candidate_only());
    }

    fn n(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    fn site() -> (DomainBinding, RouteSpec) {
        use crate::catalogue::{AppKey, ZoneKey};
        let owner = n("a");
        let host = PublicHost::parse("app.example.test").unwrap();
        let domain = DomainBinding {
            host: host.clone(),
            owner: owner.clone(),
            revision: 1,
            verified_until_ms: 100,
        };
        let route = RouteSpec {
            request: RequestKey {
                host,
                path: PublicPath::parse("/v1/items").unwrap(),
                method: PublicMethod::Get,
            },
            owner: owner.clone(),
            revision: 2,
            state: RouteState::Published,
            expires_at_ms: 90,
            ingress: n("edge"),
            protocol: Protocol::Http,
            service_revision: 5,
            primary: ServiceKey {
                app: AppKey {
                    zone: ZoneKey {
                        tenant: owner,
                        zone: n("eu"),
                    },
                    app: n("shop"),
                    deployment: n("main"),
                },
                service: n("items"),
            },
            read_replicas: vec![],
            max_body_bytes: 128,
        };
        (domain, route)
    }

    #[test]
    fn exact_route_requires_own_domain_and_never_inherits_a_method_or_prefix() {
        let (domain, route) = site();
        let snapshot =
            GatewaySnapshot::new(std::slice::from_ref(&domain), std::slice::from_ref(&route))
                .unwrap();
        assert_eq!(snapshot.inspect_exact(&route.request, 89), Ok(&route));
        for request in [
            RequestKey {
                method: PublicMethod::Head,
                ..route.request.clone()
            },
            RequestKey {
                path: PublicPath::parse("/v1/items/extra").unwrap(),
                ..route.request.clone()
            },
            RequestKey {
                host: PublicHost::parse("other.example.test").unwrap(),
                ..route.request.clone()
            },
        ] {
            assert_eq!(
                snapshot.inspect_exact(&request, 89),
                Err(RouteError::NotPublished)
            );
        }
        assert_eq!(
            snapshot.inspect_exact(&route.request, 90),
            Err(RouteError::NotPublished)
        );
        let mut foreign = route.clone();
        foreign.primary.app.zone.tenant = n("another");
        assert_eq!(
            GatewaySnapshot::new(std::slice::from_ref(&domain), &[foreign]).err(),
            Some(RouteError::Scope)
        );
        assert_eq!(
            GatewaySnapshot::new(
                std::slice::from_ref(&domain),
                &[route.clone(), route.clone()]
            )
            .err(),
            Some(RouteError::Collision)
        );
        assert_eq!(
            GatewaySnapshot::new(&[domain.clone(), domain], &[route]).err(),
            Some(RouteError::Collision)
        );
    }

    fn ingress<'a>(route: &'a RouteSpec) -> IngressFacts<'a> {
        IngressFacts {
            verified_tls: true,
            authenticated_ingress: &route.ingress,
            tls_host: &route.request.host,
            observed_body_bytes: u64::from(route.max_body_bytes),
        }
    }

    #[test]
    fn zero_clock_or_observation_time_cannot_make_a_route_eligible() {
        let (domain, route) = site();
        let snapshot = GatewaySnapshot::new(&[domain], std::slice::from_ref(&route)).unwrap();
        let mut report = HealthSample {
            service: &route.primary,
            service_revision: route.service_revision,
            observed_at_ms: 0,
            ready: true,
        };
        assert_eq!(
            snapshot.inspect_exact(&route.request, 0).err(),
            Some(RouteError::NotPublished)
        );
        assert_eq!(
            snapshot.candidate(
                &route.request,
                ingress(&route),
                std::slice::from_ref(&report),
                5
            ),
            Err(RouteError::NoEligibleBackend)
        );
        report.observed_at_ms = 4;
        assert!(snapshot
            .candidate(&route.request, ingress(&route), &[report], 5)
            .is_ok());
    }

    #[test]
    fn wrong_tls_origin_body_and_duplicate_evidence_fail_closed() {
        let (domain, route) = site();
        let snapshot = GatewaySnapshot::new(&[domain], std::slice::from_ref(&route)).unwrap();
        let health = || HealthSample {
            service: &route.primary,
            service_revision: 5,
            observed_at_ms: 15,
            ready: true,
        };
        let host = PublicHost::parse("other.example.test").unwrap();
        let claimed = n("untrusted");
        for context in [
            IngressFacts {
                verified_tls: false,
                ..ingress(&route)
            },
            IngressFacts {
                tls_host: &host,
                ..ingress(&route)
            },
            IngressFacts {
                authenticated_ingress: &claimed,
                ..ingress(&route)
            },
        ] {
            assert_eq!(
                snapshot.candidate(&route.request, context, &[health()], 20),
                Err(RouteError::WrongIngress)
            );
        }
        assert_eq!(
            snapshot.candidate(
                &route.request,
                IngressFacts {
                    observed_body_bytes: 129,
                    ..ingress(&route)
                },
                &[health()],
                20
            ),
            Err(RouteError::BodyTooLarge)
        );
        assert_eq!(
            snapshot.candidate(&route.request, ingress(&route), &[health(), health()], 20),
            Err(RouteError::AmbiguousEvidence)
        );
        assert_eq!(
            snapshot
                .candidate(&route.request, ingress(&route), &[health()], 20)
                .unwrap()
                .destination,
            &route.primary
        );
    }

    #[test]
    fn exact_read_replica_eligibility_never_allows_write_fallback() {
        let (domain, mut route) = site();
        let mut replica = route.primary.clone();
        replica.app.zone.zone = n("us");
        route.read_replicas.push(replica.clone());
        let mut write = route.clone();
        write.request.method = PublicMethod::Post;
        let snapshot = GatewaySnapshot::new(&[domain], &[route.clone(), write.clone()]).unwrap();
        let health = || HealthSample {
            service: &replica,
            service_revision: 5,
            observed_at_ms: 15,
            ready: true,
        };
        assert_eq!(
            snapshot
                .candidate(&route.request, ingress(&route), &[health()], 20)
                .unwrap()
                .destination,
            &replica
        );
        assert_eq!(
            snapshot.candidate(&write.request, ingress(&write), &[health()], 20),
            Err(RouteError::NoEligibleBackend)
        );
        assert_eq!(
            snapshot.candidate(
                &route.request,
                ingress(&route),
                &[HealthSample {
                    observed_at_ms: 21,
                    ..health()
                }],
                20
            ),
            Err(RouteError::NoEligibleBackend)
        );
        assert_eq!(
            snapshot.candidate(
                &route.request,
                ingress(&route),
                &[HealthSample {
                    service_revision: 6,
                    ..health()
                }],
                20
            ),
            Err(RouteError::NoEligibleBackend)
        );
    }
    #[test]
    fn stale_or_undeclared_backends_and_unpublished_routes_are_never_candidates() {
        let (mut domain, mut route) = site();
        domain.verified_until_ms = 100_002;
        route.expires_at_ms = 200_000;
        let mut foreign = route.primary.clone();
        foreign.app.zone.zone = n("undeclared");
        let decision =
            GatewaySnapshot::new(std::slice::from_ref(&domain), std::slice::from_ref(&route))
                .unwrap();
        let sample = |service, observed_at_ms| HealthSample {
            service,
            service_revision: 5,
            observed_at_ms,
            ready: true,
        };
        assert_eq!(
            decision.candidate(
                &route.request,
                ingress(&route),
                &[sample(&route.primary, 1)],
                30_002
            ),
            Err(RouteError::NoEligibleBackend)
        );
        assert_eq!(
            decision.candidate(
                &route.request,
                ingress(&route),
                &[sample(&foreign, 30_000)],
                30_002
            ),
            Err(RouteError::NoEligibleBackend)
        );
        assert_eq!(
            decision.candidate(
                &route.request,
                ingress(&route),
                &[sample(&route.primary, 100_001)],
                100_002
            ),
            Err(RouteError::NotPublished)
        );
        for state in [RouteState::Pending, RouteState::Revoked] {
            let dormant = RouteSpec {
                state,
                ..route.clone()
            };
            let snapshot = GatewaySnapshot::new(std::slice::from_ref(&domain), &[dormant]).unwrap();
            assert_eq!(
                snapshot.candidate(
                    &route.request,
                    ingress(&route),
                    &[sample(&route.primary, 1)],
                    2
                ),
                Err(RouteError::NotPublished)
            );
        }
        route.protocol = Protocol::Mcp;
        assert_eq!(
            GatewaySnapshot::new(&[domain], &[route]).err(),
            Some(RouteError::InvalidSnapshot)
        );
    }
}
