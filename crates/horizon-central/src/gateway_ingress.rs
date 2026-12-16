//! Conservative ingress metadata validation over the pinned HTTP types.
//! No raw wire parser, listener, body buffering, or request forwarding.
use horizon_core::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod, PublicPath, RequestKey},
};
use http::{header, request::Parts, Version};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    RequestTarget,
    Authority,
    TrustedIngress,
    Header,
    Body,
    Deadline,
    Policy,
}

/// Local TLS/session facts supplied by an independently authenticated
/// transport adapter. Never construct them from request fields or headers.
pub struct TrustedIngress {
    identity: Name,
    tls_host: PublicHost,
}

impl TrustedIngress {
    pub fn from_authenticated_tls(identity: Name, tls_host: PublicHost) -> Self {
        Self { identity, tls_host }
    }

    pub fn identity(&self) -> &Name {
        &self.identity
    }
}

const MAX_FIELDS: usize = 64;
const MAX_HEAD_FIELDS_BYTES: usize = 16_384;

pub struct CheckedHead {
    request: RequestKey,
    ingress: Name,
    normalized_fields_bytes: u16,
    declared_body_bytes: u64,
}

impl CheckedHead {
    /// Accept only the current strictly bounded HTTP/1.1 origin-form slice.
    /// HTTP/2, CONNECT, imported query policy, and upgrades are not enabled.
    pub fn parse(head: &Parts, peer: &TrustedIngress) -> Result<Self, Error> {
        if head.version != Version::HTTP_11
            || head.uri.scheme().is_some()
            || head.uri.authority().is_some()
            || head.uri.query().is_some()
        {
            return Err(Error::RequestTarget);
        }
        let path = PublicPath::parse(head.uri.path()).map_err(|_| Error::RequestTarget)?;
        let method = PublicMethod::parse(head.method.as_str()).map_err(|_| Error::RequestTarget)?;
        let hosts = head.headers.get_all(header::HOST);
        let mut hosts = hosts.iter();
        let host = hosts.next().ok_or(Error::Authority)?;
        if hosts.next().is_some() {
            return Err(Error::Authority);
        }
        let host = PublicHost::parse(host.to_str().map_err(|_| Error::Authority)?)
            .map_err(|_| Error::Authority)?;
        if host != peer.tls_host {
            return Err(Error::TrustedIngress);
        }
        let normalized_fields_bytes = inspect_headers(&head.headers)?;
        let declared_body_bytes = content_length(&head.headers)?;
        Ok(Self {
            request: RequestKey { host, path, method },
            ingress: peer.identity.clone(),
            normalized_fields_bytes,
            declared_body_bytes,
        })
    }

    pub fn request(&self) -> &RequestKey {
        &self.request
    }
    pub fn ingress(&self) -> &Name {
        &self.ingress
    }
    pub fn normalized_fields_bytes(&self) -> u16 {
        self.normalized_fields_bytes
    }
    pub fn declared_body_bytes(&self) -> u64 {
        self.declared_body_bytes
    }
}

fn inspect_headers(headers: &http::HeaderMap) -> Result<u16, Error> {
    if headers.len() > MAX_FIELDS {
        return Err(Error::Header);
    }
    let mut bytes = 2usize;
    for (field, value) in headers {
        let name = field.as_str();
        // No caller-controlled forwarding/identity or hop-by-hop metadata
        // enters this stricter profile. Raw headers are never returned.
        if name.starts_with("x-forwarded-")
            || matches!(
                name,
                "forwarded"
                    | "x-real-ip"
                    | "x-original-url"
                    | "x-rewrite-url"
                    | "x-http-method-override"
                    | "x-method-override"
                    | "proxy-authorization"
                    | "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "expect"
            )
        {
            return Err(Error::Header);
        }
        bytes = bytes
            .checked_add(name.len())
            .and_then(|sum| sum.checked_add(value.as_bytes().len()))
            .and_then(|sum| sum.checked_add(4))
            .ok_or(Error::Header)?;
        if bytes > MAX_HEAD_FIELDS_BYTES {
            return Err(Error::Header);
        }
    }
    u16::try_from(bytes).map_err(|_| Error::Header)
}

fn content_length(headers: &http::HeaderMap) -> Result<u64, Error> {
    let all = headers.get_all(header::CONTENT_LENGTH);
    let mut lengths = all.iter();
    let Some(length) = lengths.next() else {
        return Ok(0);
    };
    if lengths.next().is_some() {
        return Err(Error::Body);
    }
    let length = length.to_str().map_err(|_| Error::Body)?;
    if length.is_empty()
        || length.len() > 20
        || (length.len() > 1 && length.starts_with('0'))
        || !length.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Error::Body);
    }
    length.parse().map_err(|_| Error::Body)
}

/// Metadata for a fully counted request. This deliberately does not accept
/// the body or enforce streaming budgets; the adapter must do that first.
pub struct BoundedRequest {
    key: RequestKey,
    ingress: Name,
    observed_body_bytes: u64,
    received_at_ms: u64,
    expires_at_ms: u64,
    deadline: Instant,
    manifest_digest: [u8; 32],
}

impl CheckedHead {
    /// Check the exact manifest resource limits against the local transport's
    /// observed byte count and request timing from the same trusted clock.
    /// A monotonic deadline also prevents wall-clock changes from reviving
    /// a request that ran out of its original remaining time at this check.
    /// This structural check alone does not validate publication or a grant.
    pub fn check_manifest(
        self,
        config: &crate::gateway_manifest::RouteManifest,
        received_at_ms: u64,
        now_ms: u64,
        observed_body_bytes: u64,
    ) -> Result<BoundedRequest, Error> {
        let checked_at = Instant::now();
        let manifest_digest = config.digest().map_err(|_| Error::Policy)?;
        if self.request != config.route.request || self.ingress != config.route.ingress {
            return Err(Error::Policy);
        }
        if self.normalized_fields_bytes > config.limits.header_bytes {
            return Err(Error::Header);
        }
        if observed_body_bytes != self.declared_body_bytes
            || observed_body_bytes > u64::from(config.route.max_body_bytes)
        {
            return Err(Error::Body);
        }
        let expires_at_ms = received_at_ms
            .checked_add(u64::from(config.limits.timeout_ms))
            .ok_or(Error::Deadline)?
            .min(config.route.expires_at_ms);
        if received_at_ms == 0 || !(received_at_ms..expires_at_ms).contains(&now_ms) {
            return Err(Error::Deadline);
        }
        let deadline = checked_at
            .checked_add(Duration::from_millis(expires_at_ms - now_ms))
            .ok_or(Error::Deadline)?;
        Ok(BoundedRequest {
            key: self.request,
            ingress: self.ingress,
            observed_body_bytes,
            received_at_ms,
            expires_at_ms,
            deadline,
            manifest_digest,
        })
    }
}

impl BoundedRequest {
    pub fn request(&self) -> &RequestKey {
        &self.key
    }

    pub fn bind_publication<'a>(
        self,
        published: &crate::gateway_manifest::PublishedConfig<'a>,
        now_ms: u64,
    ) -> Result<PublishedRequest<'a>, Error> {
        check_publication(&self, published, now_ms)?;
        Ok(PublishedRequest {
            bounded: self,
            published: published.clone(),
        })
    }

    fn candidate_inputs(
        &self,
        now_ms: u64,
    ) -> Result<(&RequestKey, horizon_core::gateway::IngressFacts<'_>), Error> {
        if Instant::now() >= self.deadline
            || !(self.received_at_ms..self.expires_at_ms).contains(&now_ms)
        {
            return Err(Error::Deadline);
        }
        Ok((
            &self.key,
            horizon_core::gateway::IngressFacts {
                verified_tls: true,
                authenticated_ingress: &self.ingress,
                tls_host: &self.key.host,
                observed_body_bytes: self.observed_body_bytes,
            },
        ))
    }
}

fn check_publication(
    request: &BoundedRequest,
    published: &crate::gateway_manifest::PublishedConfig<'_>,
    now_ms: u64,
) -> Result<(), Error> {
    if request.manifest_digest != published.digest() {
        return Err(Error::Policy);
    }
    request.candidate_inputs(now_ms)?;
    published
        .gateway_snapshot(now_ms)
        .map_err(|_| Error::Policy)?;
    Ok(())
}

/// The checked request remains tied to the exact approved native pointer.
/// This is still only local input to Sentinel advice, not forwarding access.
pub struct PublishedRequest<'a> {
    bounded: BoundedRequest,
    published: crate::gateway_manifest::PublishedConfig<'a>,
}

impl PublishedRequest<'_> {
    pub fn selection(
        &self,
        now_ms: u64,
    ) -> Result<
        (
            &crate::gateway_manifest::PublishedConfig<'_>,
            &RequestKey,
            horizon_core::gateway::IngressFacts<'_>,
        ),
        Error,
    > {
        check_publication(&self.bounded, &self.published, now_ms)?;
        let (key, ingress) = self.bounded.candidate_inputs(now_ms)?;
        Ok((&self.published, key, ingress))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_manifest::{fixture_publication, Exposure, Limits, RouteManifest};
    use horizon_core::{
        catalogue::{AppKey, Protocol, ServiceKey, ZoneKey},
        gateway::{RouteSpec, RouteState},
    };
    use http::{HeaderValue, Request};

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    fn peer() -> TrustedIngress {
        TrustedIngress::from_authenticated_tls(
            name("edge"),
            PublicHost::parse("shop.example.test").unwrap(),
        )
    }

    fn parts(uri: &str, host: &str) -> Parts {
        Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri(uri)
            .header(header::HOST, host)
            .header(header::CONTENT_LENGTH, "3")
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    fn manifest() -> RouteManifest {
        let owner = name("a");
        RouteManifest {
            route: RouteSpec {
                request: RequestKey {
                    host: PublicHost::parse("shop.example.test").unwrap(),
                    path: PublicPath::parse("/items").unwrap(),
                    method: PublicMethod::Post,
                },
                owner: owner.clone(),
                revision: 1,
                state: RouteState::Published,
                expires_at_ms: 5_000,
                ingress: name("edge"),
                protocol: Protocol::Http,
                service_revision: 2,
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
                max_body_bytes: 3,
            },
            exposure: Exposure::AppAuthenticated {
                policy: name("customers"),
            },
            limits: Limits {
                header_bytes: 512,
                timeout_ms: 100,
                in_flight: 8,
                requests_per_minute: 120,
            },
        }
    }

    #[test]
    fn frozen_wall_clock_does_not_extend_a_counted_request() {
        let config = manifest();
        let head = CheckedHead::parse(&parts("/items", "shop.example.test"), &peer()).unwrap();
        let mut request = head.check_manifest(&config, 100, 110, 3).unwrap();
        request.deadline = Instant::now();
        let published = fixture_publication(&config, 110);
        assert_eq!(
            request.bind_publication(&published, 110).err(),
            Some(Error::Deadline)
        );
    }

    #[test]
    fn parser_accepts_only_exact_peer_authority_and_safe_request_framing() {
        let peer = peer();
        let valid = || parts("/items", "shop.example.test");
        assert_eq!(
            CheckedHead::parse(&valid(), &peer)
                .unwrap()
                .declared_body_bytes(),
            3
        );
        assert_eq!(
            CheckedHead::parse(&parts("/items", "other.example.test"), &peer).err(),
            Some(Error::TrustedIngress)
        );
        for uri in [
            "https://shop.example.test/items",
            "/items?limit=2",
            "/a%2Fb",
            "//items",
        ] {
            assert_eq!(
                CheckedHead::parse(&parts(uri, "shop.example.test"), &peer).err(),
                Some(Error::RequestTarget)
            );
        }
        let mut ambiguous = valid();
        ambiguous
            .headers
            .append(header::HOST, HeaderValue::from_static("shop.example.test"));
        assert_eq!(
            CheckedHead::parse(&ambiguous, &peer).err(),
            Some(Error::Authority)
        );
        let mut repeated = valid();
        repeated
            .headers
            .append(header::CONTENT_LENGTH, HeaderValue::from_static("3"));
        assert_eq!(
            CheckedHead::parse(&repeated, &peer).err(),
            Some(Error::Body)
        );
        for forbidden in [
            "forwarded",
            "x-forwarded-host",
            "transfer-encoding",
            "connection",
            "x-http-method-override",
        ] {
            let mut head = valid();
            head.headers
                .insert(forbidden, HeaderValue::from_static("example"));
            assert_eq!(CheckedHead::parse(&head, &peer).err(), Some(Error::Header));
        }
    }

    #[test]
    fn exact_approved_read_requires_current_request_access_before_local_accounting() {
        use crate::{
            gateway_access::{AccessClass, ApplicationGate, Caller},
            gateway_budget::{Error as BudgetError, GatewayBudget},
        };
        use std::time::{SystemTime, UNIX_EPOCH};

        let now = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let mut config = manifest();
        config.route.request.method = PublicMethod::Get;
        config.route.expires_at_ms = now + 60_000;
        config.route.max_body_bytes = 0;
        config.exposure = Exposure::AnonymousReadOnly;
        config.limits.timeout_ms = 5_000;
        config.limits.in_flight = 1;
        let parts = Request::builder()
            .method("GET")
            .uri("/items")
            .header(header::HOST, "shop.example.test")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let publication = fixture_publication(&config, now);
        let checked = CheckedHead::parse(&parts, &peer())
            .unwrap()
            .check_manifest(&config, now, now, 0)
            .unwrap()
            .bind_publication(&publication, now)
            .unwrap();
        let auth = horizon_auth::Client::new(
            "https://auth.example.test",
            "https://central.example.test/gateway",
            name("fixture"),
        )
        .unwrap();
        let gate = ApplicationGate::new(auth);
        let access = gate.authorize(&checked, Caller::Anonymous).unwrap();
        assert_eq!(access.class(), AccessClass::AnonymousRead);
        let budget = GatewayBudget::default();
        let slot = budget.admit_checked(access.request(), now).unwrap();
        assert_eq!(
            budget.admit_checked(access.request(), now).err(),
            Some(BudgetError::Busy)
        );
        drop(slot);
        assert!(budget.admit_checked(access.request(), now).is_ok());

        let mut expired = checked;
        expired.bounded.deadline = Instant::now();
        assert_eq!(
            gate.authorize(&expired, Caller::Anonymous).err(),
            Some(crate::gateway_access::Error::StaleRequest)
        );
        assert_eq!(
            budget.admit_checked(&expired, now).err(),
            Some(BudgetError::Policy)
        );
    }

    #[test]
    fn counted_request_cannot_move_to_another_published_config_or_outlive_its_deadline() {
        let config = manifest();
        let peer = peer();
        let head = || CheckedHead::parse(&parts("/items", "shop.example.test"), &peer).unwrap();
        assert_eq!(
            head().check_manifest(&config, 100, 110, 4).err(),
            Some(Error::Body)
        );
        assert_eq!(
            head().check_manifest(&config, 100, 110, 2).err(),
            Some(Error::Body)
        );
        assert_eq!(
            head().check_manifest(&config, 100, 200, 3).err(),
            Some(Error::Deadline)
        );
        assert_eq!(
            head().check_manifest(&config, 100, 99, 3).err(),
            Some(Error::Deadline)
        );
        let published = fixture_publication(&config, 110);
        let checked = head()
            .check_manifest(&config, 100, 110, 3)
            .unwrap()
            .bind_publication(&published, 110)
            .unwrap();
        assert_eq!(checked.selection(111).unwrap().1, &config.route.request);
        assert!(checked.selection(200).is_err());
        let mut other = config.clone();
        other.limits.timeout_ms += 1;
        let other = fixture_publication(&other, 110);
        assert_eq!(
            head()
                .check_manifest(&config, 100, 110, 3)
                .unwrap()
                .bind_publication(&other, 110)
                .err(),
            Some(Error::Policy)
        );
    }
}
