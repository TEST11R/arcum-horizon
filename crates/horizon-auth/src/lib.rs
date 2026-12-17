#![forbid(unsafe_code)]
//! Central Horizon's scoped catalogue boundary to Arcum Auth.
//!
//! Arcum Auth owns credentials, revocation and policy. This client calls the
//! independent pinned service and interprets only exact scoped decisions.
//! It neither issues a grant nor authenticates against any local fallback.
use horizon_core::catalogue::{AppKey, Name, ServiceKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::{
    http::Response,
    tls::{Certificate, RootCerts, TlsConfig},
    Agent, Body,
};

pub const READ_ACTION: &str = "mcp.horizon.catalogue.read";
const MEMBERSHIP_READ_ACTION: &str = "mcp.horizon.catalogue.membership.read";
const REVISION_READ_ACTION: &str = "mcp.horizon.catalogue.revision.read";
const WITHDRAW_ACTION: &str = "mcp.horizon.catalogue.withdraw";
const PUBLISH_ACTION: &str = "mcp.horizon.catalogue.publish";

/// Separate management actions: a read or a domain-control proof never
/// implies a route write, and a route grant never implies domain revoke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayAction {
    ReadDomain,
    ReserveDomain,
    RenewDomain,
    RevokeDomain,
    ReadRoute,
    PublishRoute,
    WithdrawRoute,
    AppAccess,
    OwnerAccess,
}

impl GatewayAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadDomain => "mcp.horizon.gateway.domain.read",
            Self::ReserveDomain => "mcp.horizon.gateway.domain.reserve",
            Self::RenewDomain => "mcp.horizon.gateway.domain.renew",
            Self::RevokeDomain => "mcp.horizon.gateway.domain.revoke",
            Self::ReadRoute => "mcp.horizon.gateway.route.read",
            Self::PublishRoute => "mcp.horizon.gateway.route.publish",
            Self::WithdrawRoute => "mcp.horizon.gateway.route.withdraw",
            Self::AppAccess => "mcp.horizon.gateway.app.access",
            Self::OwnerAccess => "mcp.horizon.gateway.owner.access",
        }
    }

    pub fn route_scope(self) -> bool {
        matches!(
            self,
            Self::ReadRoute
                | Self::PublishRoute
                | Self::WithdrawRoute
                | Self::AppAccess
                | Self::OwnerAccess
        )
    }

    /// Render an exact, bounded policy identifier. The local authenticated
    /// coordinator, not the request, supplies the canonical scope digest.
    pub fn resource(self, digest: [u8; 32]) -> Result<String, Denial> {
        use std::fmt::Write;
        if digest == [0; 32] {
            return Err(Denial::InvalidRequest);
        }
        let mut resource = if matches!(self, Self::AppAccess | Self::OwnerAccess) {
            "horizon.gateway.access/"
        } else if self.route_scope() {
            "horizon.gateway.route/"
        } else {
            "horizon.gateway.domain/"
        }
        .to_owned();
        for byte in digest {
            write!(resource, "{byte:02x}").map_err(|_| Denial::InvalidRequest)?;
        }
        Ok(resource)
    }
}

/// Each operation needs an independent exact Arcum Auth decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkforceAction {
    Heartbeat,
    HeartbeatRead,
    WorkerRetire,
    WorkerEnroll,
    WorkerRead,
    Preview,
    Assign,
    Revoke,
    Receipt,
}

impl WorkforceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Heartbeat => "mcp.horizon.workforce.heartbeat",
            Self::HeartbeatRead => "mcp.horizon.workforce.heartbeat.read",
            Self::WorkerRetire => "mcp.horizon.workforce.worker.retire",
            Self::WorkerEnroll => "mcp.horizon.workforce.worker.enroll",
            Self::WorkerRead => "mcp.horizon.workforce.worker.read",
            Self::Preview => "mcp.horizon.workforce.preview",
            Self::Assign => "mcp.horizon.workforce.assign",
            Self::Revoke => "mcp.horizon.workforce.revoke",
            Self::Receipt => "mcp.horizon.workforce.receipt",
        }
    }

    pub fn resource(self, digest: [u8; 32]) -> Result<String, Denial> {
        use std::fmt::Write;
        if digest == [0; 32] {
            return Err(Denial::InvalidRequest);
        }
        let mut resource = format!("{}/", self.as_str());
        for byte in digest {
            write!(resource, "{byte:02x}").map_err(|_| Denial::InvalidRequest)?;
        }
        Ok(resource)
    }
}

pub struct WorkforceDecision(Decision);

impl WorkforceDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

/// Current preflight and historical receipt disclosure are separate scopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegionalAction {
    Preflight,
    ReceiptRead,
}

impl RegionalAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "mcp.horizon.regional.preflight",
            Self::ReceiptRead => "mcp.horizon.regional.receipt.read",
        }
    }

    pub fn resource(self, digest: [u8; 32]) -> Result<String, Denial> {
        use std::fmt::Write;
        if digest == [0; 32] {
            return Err(Denial::InvalidRequest);
        }
        let mut resource = format!("{}/", self.as_str());
        for byte in digest {
            write!(resource, "{byte:02x}").map_err(|_| Denial::InvalidRequest)?;
        }
        Ok(resource)
    }
}

pub struct RegionalDecision(Decision);

impl RegionalDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

const INTENT_RECORD: &str = "mcp.horizon.application.intent.record";
const INTENT_READ: &str = "mcp.horizon.application.intent.read";

/// Separate from publication, preflight and historical receipt scopes.
pub struct IntentRecordDecision(Decision);

impl IntentRecordDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

pub struct IntentReadDecision(Decision);
impl IntentReadDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

fn intent_resource(action: &str, digest: [u8; 32]) -> Result<String, Denial> {
    use std::fmt::Write;
    if digest == [0; 32] {
        return Err(Denial::InvalidRequest);
    }
    let mut resource = format!("{action}/");
    for byte in digest {
        write!(resource, "{byte:02x}").map_err(|_| Denial::InvalidRequest)?;
    }
    Ok(resource)
}

/// Canonical resource for one exact application intent write. Formatting
/// this resource does not authenticate, issue a grant or contact the issuer.
pub fn intent_record_resource(digest: [u8; 32]) -> Result<String, Denial> {
    intent_resource(INTENT_RECORD, digest)
}

#[derive(Clone, Copy)]
enum CatalogueAction {
    Read,
    Publish,
    Withdraw,
    RevisionRead,
    MembershipRead,
    Gateway(GatewayAction),
    Workforce(WorkforceAction),
    Regional(RegionalAction),
    IntentRecord,
    IntentRead,
}

impl CatalogueAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => READ_ACTION,
            Self::Publish => PUBLISH_ACTION,
            Self::Withdraw => WITHDRAW_ACTION,
            Self::RevisionRead => REVISION_READ_ACTION,
            Self::MembershipRead => MEMBERSHIP_READ_ACTION,
            Self::Gateway(action) => action.as_str(),
            Self::Workforce(action) => action.as_str(),
            Self::Regional(action) => action.as_str(),
            Self::IntentRecord => INTENT_RECORD,
            Self::IntentRead => INTENT_READ,
        }
    }
}

const HEALTH: &str = "/health";
const INTROSPECT: &str = "/v1/oauth/introspect";
const AUTHORIZE: &str = "/v1/authorize";
const MAX_REPLY: u64 = 8 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidConfiguration,
    InvalidRequest,
    Unavailable,
    InvalidReply,
    NotReady,
    Inactive,
    Expired,
    WrongSubject,
    WrongAudience,
    WrongScope,
    Rejected,
}

/// Distinct proofs must be for the corresponding POSTs at the configured Auth
/// issuer. They are supplied by the credential holder, never minted by Central.
#[derive(Default)]
pub struct Proofs<'a> {
    pub introspect: Option<&'a str>,
    pub authorize: Option<&'a str>,
}

/// A fresh reply for one exact read. Not a cache entry or destination grant.
#[derive(Debug, Eq, PartialEq)]
pub struct ReadDecision(Decision);

/// Fresh permission to observe one deployment's current fence, not its members.
#[derive(Debug, Eq, PartialEq)]
pub struct RevisionReadDecision(Decision);

impl RevisionReadDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

/// Permission to disclose names from one exact deployment, not service details.
#[derive(Debug, Eq, PartialEq)]
pub struct MembershipReadDecision(Decision);

impl MembershipReadDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

/// Fresh scoped management evidence, not a route configuration signature.
#[derive(Debug, Eq, PartialEq)]
pub struct GatewayDecision(Decision);

impl GatewayDecision {
    /// The issuer's absolute expiry, not a revocation check.
    pub fn valid_until(&self) -> Option<SystemTime> {
        UNIX_EPOCH.checked_add(Duration::from_secs(self.0.expires_at))
    }

    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

/// Independently allowed publication of metadata for an exact service.
#[derive(Debug, Eq, PartialEq)]
pub struct PublishDecision(Decision);

/// Independently allowed withdrawal of metadata for an exact service.
#[derive(Debug, Eq, PartialEq)]
pub struct WithdrawDecision(Decision);

impl WithdrawDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Decision {
    id: String,
    policy_version: String,
    expires_at: u64,
    deadline: Option<Instant>,
}

impl Decision {
    fn is_unexpired(&self) -> bool {
        now_seconds().is_ok_and(|wall| self.is_unexpired_at(wall, Instant::now()))
    }

    fn is_unexpired_at(&self, wall: u64, monotonic: Instant) -> bool {
        self.deadline.is_some_and(|deadline| monotonic < deadline) && wall < self.expires_at
    }
}

impl ReadDecision {
    /// Absolute validity limit carried by the verified Auth decision.
    /// It is not a new revocation check or a grant to a different operation.
    pub fn valid_until(&self) -> Option<SystemTime> {
        UNIX_EPOCH.checked_add(Duration::from_secs(self.0.expires_at))
    }

    /// Process-local upper bound captured before the issuer calls.
    pub fn monotonic_deadline(&self) -> Option<Instant> {
        self.0.deadline
    }

    /// A disclosure-time expiry check, not a fresh revocation check.
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }

    pub fn id(&self) -> &str {
        &self.0.id
    }
    pub fn policy_version(&self) -> &str {
        &self.0.policy_version
    }
}

impl PublishDecision {
    pub fn is_unexpired(&self) -> bool {
        self.0.is_unexpired()
    }

    pub fn id(&self) -> &str {
        &self.0.id
    }
}

pub struct Client {
    origin: String,
    audience: String,
    trust_domain: Name,
    agent: Agent,
}

impl Client {
    /// Deployment-supplied origin and resource indicator, never a user URL.
    /// Uses normal TLS certificate/hostname validation and disables redirects
    /// and proxy discovery so the credential stays at this trusted origin.
    pub fn new(origin: &str, audience: &str, trust_domain: Name) -> Result<Self, Denial> {
        Self::with_roots(origin, audience, trust_domain, RootCerts::WebPki)
    }

    /// Trust an operator-supplied private CA without relaxing hostname or chain validation.
    pub fn with_ca(
        origin: &str,
        audience: &str,
        trust_domain: Name,
        ca_pem: &[u8],
    ) -> Result<Self, Denial> {
        if ca_pem.len() > 16_384 {
            return Err(Denial::InvalidConfiguration);
        }
        let certificate =
            Certificate::from_pem(ca_pem).map_err(|_| Denial::InvalidConfiguration)?;
        Self::with_roots(
            origin,
            audience,
            trust_domain,
            RootCerts::new_with_certs(&[certificate]),
        )
    }

    fn with_roots(
        origin: &str,
        audience: &str,
        trust_domain: Name,
        roots: RootCerts,
    ) -> Result<Self, Denial> {
        let origin = https_uri(origin)?;
        if origin.path() != "/" || origin.query().is_some() {
            return Err(Denial::InvalidConfiguration);
        }
        https_uri(audience)?;
        let agent = Agent::config_builder()
            .tls_config(TlsConfig::builder().root_certs(roots).build())
            .https_only(true)
            .max_redirects(0)
            .max_idle_connections(0)
            .proxy(None)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(3)))
            .build()
            .into();
        Ok(Self {
            origin: format!(
                "https://{}",
                origin.authority().ok_or(Denial::InvalidConfiguration)?
            ),
            audience: audience.to_owned(),
            trust_domain,
            agent,
        })
    }

    /// Use the caller's own access token as actor and subject. There is no
    /// shared operator credential. The application supplies the expected identity
    /// from its bound session, not from asserted request parameters.
    pub fn catalogue_read(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
    ) -> Result<ReadDecision, Denial> {
        self.catalogue_authorize(token, principal, key, proofs, CatalogueAction::Read)
            .map(ReadDecision)
    }

    /// Uses canonical Auth authorize and introspection with a distinct exact
    /// publication action. Read-only tokens and missing proofs are denied.
    pub fn catalogue_publish(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
    ) -> Result<PublishDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        self.catalogue_authorize(token, principal, key, proofs, CatalogueAction::Publish)
            .map(PublishDecision)
    }

    /// A publication or read token cannot withdraw a service.
    pub fn catalogue_withdraw(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
    ) -> Result<WithdrawDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        self.catalogue_authorize(token, principal, key, proofs, CatalogueAction::Withdraw)
            .map(WithdrawDecision)
    }

    /// Service discovery and write grants do not imply revision-read access.
    pub fn catalogue_revision_read(
        &self,
        token: &str,
        principal: &Name,
        app: &AppKey,
        proofs: Proofs<'_>,
    ) -> Result<RevisionReadDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        self.catalogue_authorize_resource(
            token,
            principal,
            &app.zone.tenant,
            &revision_resource_for(app)?,
            proofs,
            CatalogueAction::RevisionRead,
        )
        .map(RevisionReadDecision)
    }

    /// Neither service reads nor revision reads imply membership enumeration.
    pub fn catalogue_membership_read(
        &self,
        token: &str,
        principal: &Name,
        app: &AppKey,
        proofs: Proofs<'_>,
    ) -> Result<MembershipReadDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        self.catalogue_authorize_resource(
            token,
            principal,
            &app.zone.tenant,
            &deployment_resource_for("membership", app)?,
            proofs,
            CatalogueAction::MembershipRead,
        )
        .map(MembershipReadDecision)
    }

    /// Use canonical introspection and exact authorize on the dedicated
    /// gateway action. Both separate request-bound proofs are mandatory.
    pub fn gateway_authorize(
        &self,
        token: &str,
        principal: &Name,
        tenant: &Name,
        target: (GatewayAction, [u8; 32]),
        proofs: Proofs<'_>,
    ) -> Result<GatewayDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        let (action, digest) = target;
        self.catalogue_authorize_resource(
            token,
            principal,
            tenant,
            &action.resource(digest)?,
            proofs,
            CatalogueAction::Gateway(action),
        )
        .map(GatewayDecision)
    }

    /// The trusted coordinator computes the request digest. Never forward
    /// a resource selected by the requester or cache the decision.
    pub fn workforce_authorize(
        &self,
        token: &str,
        principal: &Name,
        tenant: &Name,
        target: (WorkforceAction, [u8; 32]),
        proofs: Proofs<'_>,
    ) -> Result<WorkforceDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        let (action, digest) = target;
        self.catalogue_authorize_resource(
            token,
            principal,
            tenant,
            &action.resource(digest)?,
            proofs,
            CatalogueAction::Workforce(action),
        )
        .map(WorkforceDecision)
    }

    /// Obtain the exact regional action from the existing Arcum Auth
    /// introspection/authorization path. Both DPoP proofs must be supplied.
    pub fn regional_authorize(
        &self,
        token: &str,
        principal: &Name,
        tenant: &Name,
        target: (RegionalAction, [u8; 32]),
        proofs: Proofs<'_>,
    ) -> Result<RegionalDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        let (action, digest) = target;
        self.catalogue_authorize_resource(
            token,
            principal,
            tenant,
            &action.resource(digest)?,
            proofs,
            CatalogueAction::Regional(action),
        )
        .map(RegionalDecision)
    }

    /// Require an issuer decision for exactly the application principal,
    /// tenant and immutable intent digest. No app role implies this scope.
    pub fn application_intent_record(
        &self,
        token: &str,
        principal: &Name,
        tenant: &Name,
        intent: [u8; 32],
        proofs: Proofs<'_>,
    ) -> Result<IntentRecordDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        self.catalogue_authorize_resource(
            token,
            principal,
            tenant,
            &intent_record_resource(intent)?,
            proofs,
            CatalogueAction::IntentRecord,
        )
        .map(IntentRecordDecision)
    }

    /// Independently authorize a historical exact intent observation. This
    /// scope does not grant the original write or permit replay.
    pub fn application_intent_read(
        &self,
        token: &str,
        principal: &Name,
        tenant: &Name,
        intent: [u8; 32],
        proofs: Proofs<'_>,
    ) -> Result<IntentReadDecision, Denial> {
        if proofs.introspect.is_none() || proofs.authorize.is_none() {
            return Err(Denial::InvalidRequest);
        }
        self.catalogue_authorize_resource(
            token,
            principal,
            tenant,
            &intent_resource(INTENT_READ, intent)?,
            proofs,
            CatalogueAction::IntentRead,
        )
        .map(IntentReadDecision)
    }

    fn catalogue_authorize(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
        action: CatalogueAction,
    ) -> Result<Decision, Denial> {
        self.catalogue_authorize_resource(
            token,
            principal,
            &key.app.zone.tenant,
            &resource_for(key)?,
            proofs,
            action,
        )
    }

    fn catalogue_authorize_resource(
        &self,
        token: &str,
        principal: &Name,
        tenant: &Name,
        resource: &str,
        proofs: Proofs<'_>,
        action: CatalogueAction,
    ) -> Result<Decision, Denial> {
        if !safe_token(token, 512)
            || proofs.introspect.is_some_and(|p| !safe_token(p, 8192))
            || proofs.authorize.is_some_and(|p| !safe_token(p, 8192))
            || proofs.introspect.is_some() != proofs.authorize.is_some()
            || proofs
                .introspect
                .is_some_and(|p| Some(p) == proofs.authorize)
        {
            return Err(Denial::InvalidRequest);
        }
        let start = Instant::now();
        let observed_wall = SystemTime::now();
        self.verify_native_health()?;

        let introspected: Introspection =
            self.post(INTROSPECT, token, proofs.introspect, &TokenBody { token })?;
        let expires = check_introspection_for(
            introspected,
            tenant,
            principal,
            &self.audience,
            now_seconds()?,
            action,
        )?;

        let reply: DecisionWire = self.post(
            AUTHORIZE,
            token,
            proofs.authorize,
            &ActionBody {
                action: action.as_str(),
                resource,
            },
        )?;
        let after = SystemTime::now();
        if after < observed_wall || now_seconds()? >= expires {
            return Err(Denial::Expired);
        }
        let deadline = decision_deadline(start, observed_wall, expires)?;
        if Instant::now() >= deadline {
            return Err(Denial::Expired);
        }
        let mut decision = check_decision_for(reply, tenant, resource, action)?;
        decision.expires_at = expires;
        decision.deadline = Some(deadline);
        Ok(decision)
    }

    pub fn trust_domain(&self) -> &Name {
        &self.trust_domain
    }

    /// Health, native credential introspection and an exact policy decision.
    /// The caller must configure this client for the intended Auth instance.
    /// Auth can consume wake budget; do not blindly retry an unknown result.
    pub fn check_readiness_canary(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
    ) -> Result<ReadDecision, Denial> {
        let decision = self.catalogue_read(token, principal, key, proofs)?;
        if !decision.is_unexpired() {
            return Err(Denial::Expired);
        }
        Ok(decision)
    }

    /// Checks the pinned Auth health contract over authenticated TLS. This is
    /// not evidence of a live native storage round trip or of token authorization.
    pub fn verify_native_health(&self) -> Result<(), Denial> {
        let health: Health = response(
            self.agent
                .get(format!("{}{HEALTH}", self.origin))
                .header("accept", "application/json")
                .call()
                .map_err(|_| Denial::Unavailable)?,
        )?;
        check_health(health, &self.trust_domain)
    }

    fn post<T: Serialize, U: DeserializeOwned>(
        &self,
        path: &str,
        token: &str,
        proof: Option<&str>,
        payload: &T,
    ) -> Result<U, Denial> {
        let mut request = self
            .agent
            .post(format!("{}{path}", self.origin))
            .header("accept", "application/json")
            .header("resource", &self.audience)
            .header("authorization", confidential(&format!("Bearer {token}"))?);
        if let Some(proof) = proof {
            request = request.header("dpop", confidential(proof)?);
        }
        response(
            request
                .send_json(payload)
                .map_err(|_| Denial::Unavailable)?,
        )
    }
}

fn confidential(value: &str) -> Result<http::HeaderValue, Denial> {
    let mut h = http::HeaderValue::from_str(value).map_err(|_| Denial::InvalidRequest)?;
    h.set_sensitive(true);
    Ok(h)
}

fn https_uri(raw: &str) -> Result<http::Uri, Denial> {
    let uri: http::Uri = raw.parse().map_err(|_| Denial::InvalidConfiguration)?;
    let authority = uri.authority().ok_or(Denial::InvalidConfiguration)?;
    if raw.len() > 128
        || raw.contains('#')
        || authority.host().is_empty()
        || authority.as_str().contains('@')
        || uri.scheme_str() != Some("https")
        || authority.port().is_some_and(|p| p.as_u16() == 0)
    {
        return Err(Denial::InvalidConfiguration);
    }
    Ok(uri)
}

fn safe_token(token: &str, max: usize) -> bool {
    !token.is_empty()
        && token.len() <= max
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn resource_for(key: &ServiceKey) -> Result<String, Denial> {
    let app = &key.app;
    let path = [
        &app.zone.tenant,
        &app.zone.zone,
        &app.app,
        &app.deployment,
        &key.service,
    ]
    .map(Name::as_str)
    .join("/");
    let resource = format!("horizon.catalogue/{path}");
    if resource.len() > 128 {
        return Err(Denial::InvalidRequest);
    }
    Ok(resource)
}

fn revision_resource_for(app: &AppKey) -> Result<String, Denial> {
    deployment_resource_for("revision", app)
}

fn deployment_resource_for(kind: &str, app: &AppKey) -> Result<String, Denial> {
    let path = [&app.zone.tenant, &app.zone.zone, &app.app, &app.deployment]
        .map(Name::as_str)
        .join("/");
    let resource = format!("horizon.catalogue.{kind}/{path}");
    if resource.len() > 128 {
        return Err(Denial::InvalidRequest);
    }
    Ok(resource)
}

// Sample monotonic time before wall time so the derived limit cannot be
// extended by time spent contacting the issuer.
fn decision_deadline(start: Instant, wall: SystemTime, expires: u64) -> Result<Instant, Denial> {
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(expires))
        .ok_or(Denial::InvalidReply)?;
    let remaining = expiry.duration_since(wall).map_err(|_| Denial::Expired)?;
    start.checked_add(remaining).ok_or(Denial::InvalidReply)
}

fn now_seconds() -> Result<u64, Denial> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Denial::Unavailable)
}

fn response<T: DeserializeOwned>(mut response: Response<Body>) -> Result<T, Denial> {
    let code = response.status().as_u16();
    if code != 200 {
        return Err(if [401, 403].contains(&code) {
            Denial::Rejected
        } else {
            Denial::Unavailable
        });
    }
    let kind = response
        .headers()
        .get("content-type")
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.split(';').next());
    if kind != Some("application/json") {
        return Err(Denial::InvalidReply);
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_REPLY)
        .read_to_vec()
        .map_err(|_| Denial::InvalidReply)?;
    serde_json::from_slice(&bytes).map_err(|_| Denial::InvalidReply)
}

#[derive(Deserialize)]
struct Health {
    status: String,
    storage: String,
    trust_domain: String,
    bootstrapped: bool,
    posture: String,
}

fn check_health(health: Health, trust_domain: &Name) -> Result<(), Denial> {
    if health.status != "ok"
        || health.storage != "ssdb-grid"
        || health.trust_domain != trust_domain.as_str()
        || !health.bootstrapped
        || health.posture != "normal"
    {
        return Err(Denial::NotReady);
    }
    Ok(())
}

#[derive(Serialize)]
struct TokenBody<'a> {
    token: &'a str,
}

#[derive(Deserialize)]
struct Introspection {
    active: bool,
    tenant: Option<String>,
    principal_id: Option<String>,
    scope: Option<String>,
    exp: Option<u64>,
    aud: Option<Vec<String>>,
}

fn check_introspection_for(
    reply: Introspection,
    tenant: &Name,
    principal: &Name,
    audience: &str,
    now: u64,
    action: CatalogueAction,
) -> Result<u64, Denial> {
    if !reply.active {
        return Err(Denial::Inactive);
    }
    if reply.tenant.as_deref() != Some(tenant.as_str())
        || reply.principal_id.as_deref() != Some(principal.as_str())
    {
        return Err(Denial::WrongSubject);
    }
    let expires = reply
        .exp
        .filter(|&expires| expires > now)
        .ok_or(Denial::Expired)?;
    if !matches!(reply.aud.as_deref(), Some([only]) if only == audience) {
        return Err(Denial::WrongAudience);
    }
    if !reply.scope.as_deref().is_some_and(|s| {
        s.split_ascii_whitespace()
            .any(|scope| scope == action.as_str())
    }) {
        return Err(Denial::WrongScope);
    }
    Ok(expires)
}

#[derive(Serialize)]
struct ActionBody<'a> {
    action: &'a str,
    resource: &'a str,
}

#[derive(Deserialize)]
struct DecisionWire {
    id: String,
    effect: String,
    policy_version: String,
    action: String,
    resource: String,
    tenant: String,
    obligations: Vec<String>,
}

fn check_decision_for(
    reply: DecisionWire,
    tenant: &Name,
    resource: &str,
    action: CatalogueAction,
) -> Result<Decision, Denial> {
    if reply.effect != "allow" || !reply.obligations.is_empty() {
        return Err(Denial::Rejected);
    }
    if reply.action != action.as_str()
        || reply.resource != resource
        || reply.tenant != tenant.as_str()
    {
        return Err(Denial::WrongScope);
    }
    if !safe_token(&reply.id, 128) || !safe_token(&reply.policy_version, 128) {
        return Err(Denial::InvalidReply);
    }
    Ok(Decision {
        id: reply.id,
        policy_version: reply.policy_version,
        expires_at: 0,
        deadline: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::catalogue::{AppKey, ZoneKey};

    #[test]
    fn issuer_decision_expires_at_monotonic_boundary_even_after_wall_rollback() {
        let start = Instant::now();
        let wall = UNIX_EPOCH + Duration::from_millis(10_500);
        let deadline = decision_deadline(start, wall, 12).unwrap();
        assert_eq!(deadline.duration_since(start), Duration::from_millis(1_500));
        let decision = Decision {
            id: "id".into(),
            policy_version: "v1".into(),
            expires_at: 12,
            deadline: Some(deadline),
        };
        assert!(decision.is_unexpired_at(11, deadline - Duration::from_millis(1)));
        assert!(!decision.is_unexpired_at(11, deadline));
        assert!(!decision.is_unexpired_at(12, start));
        assert_eq!(decision_deadline(start, wall, 10), Err(Denial::Expired));
    }

    fn check_introspection(
        reply: Introspection,
        tenant: &Name,
        principal: &Name,
        audience: &str,
        now: u64,
    ) -> Result<u64, Denial> {
        check_introspection_for(
            reply,
            tenant,
            principal,
            audience,
            now,
            CatalogueAction::Read,
        )
    }

    fn check_decision(
        reply: DecisionWire,
        tenant: &Name,
        resource: &str,
    ) -> Result<ReadDecision, Denial> {
        check_decision_for(reply, tenant, resource, CatalogueAction::Read).map(ReadDecision)
    }

    const AUD: &str = "https://central.example.test/catalogue";
    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn key() -> ServiceKey {
        ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("EU1"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("items"),
        }
    }
    fn introspect() -> Introspection {
        serde_json::from_value(serde_json::json!({
            "active":true, "tenant":"owner", "principal_id":"app-1",
            "scope":"mcp.horizon.catalogue.read other", "exp":102, "aud":[AUD],
        }))
        .unwrap()
    }
    fn decision() -> DecisionWire {
        serde_json::from_value(serde_json::json!({
            "id":"dec_123", "effect":"allow", "reason":"allow rule", "policy_version":"v1",
            "action":READ_ACTION, "resource":"horizon.catalogue/owner/EU1/shop/one/items",
            "tenant":"owner", "obligations":[], "cache_ms":60000,
        }))
        .unwrap()
    }
    #[test]
    fn app_intent_write_requires_its_own_scope_and_exact_target() {
        let tenant = n("owner");
        let app = n("app-1");
        let action = CatalogueAction::IntentRecord;
        let target = intent_resource(INTENT_RECORD, [6; 32]).unwrap();
        assert_ne!(target, intent_resource(INTENT_RECORD, [7; 32]).unwrap());
        let mut claims = introspect();
        claims.scope = Some(RegionalAction::Preflight.as_str().into());
        assert_eq!(
            check_introspection_for(claims, &tenant, &app, AUD, 100, action),
            Err(Denial::WrongScope)
        );
        let mut claims = introspect();
        claims.scope = Some(INTENT_READ.into());
        assert_eq!(
            check_introspection_for(claims, &tenant, &app, AUD, 100, action),
            Err(Denial::WrongScope)
        );
        let mut claims = introspect();
        claims.scope = Some(INTENT_RECORD.into());
        assert_eq!(
            check_introspection_for(claims, &tenant, &app, AUD, 100, action),
            Ok(102)
        );
        let mut wire = decision();
        wire.action = INTENT_RECORD.into();
        wire.resource = target.clone();
        assert!(check_decision_for(wire, &tenant, &target, action).is_ok());
        let mut wire = decision();
        wire.action = INTENT_READ.into();
        wire.resource = target.clone();
        assert!(matches!(
            check_decision_for(wire, &tenant, &target, action),
            Err(Denial::WrongScope)
        ));
        let mut wire = decision();
        wire.action = INTENT_RECORD.into();
        wire.resource = intent_resource(INTENT_RECORD, [7; 32]).unwrap();
        assert!(matches!(
            check_decision_for(wire, &tenant, &target, action),
            Err(Denial::WrongScope)
        ));
        let client = Client::new("https://auth.example.test", AUD, n("arcum.local")).unwrap();
        assert!(matches!(
            client.application_intent_record("fixture", &app, &tenant, [6; 32], Proofs::default()),
            Err(Denial::InvalidRequest)
        ));
    }

    #[test]
    fn intent_read_requires_separate_exact_scope_and_decision() {
        let tenant = n("owner");
        let subject = n("app-1");
        let target = intent_resource(INTENT_READ, [6; 32]).unwrap();
        assert_ne!(target, intent_resource(INTENT_RECORD, [6; 32]).unwrap());
        let mut claims = introspect();
        claims.scope = Some(INTENT_RECORD.into());
        assert_eq!(
            check_introspection_for(
                claims,
                &tenant,
                &subject,
                AUD,
                100,
                CatalogueAction::IntentRead
            ),
            Err(Denial::WrongScope)
        );
        let mut claims = introspect();
        claims.scope = Some(INTENT_READ.into());
        assert_eq!(
            check_introspection_for(
                claims,
                &tenant,
                &subject,
                AUD,
                100,
                CatalogueAction::IntentRead
            ),
            Ok(102)
        );
        let mut wire = decision();
        wire.action = INTENT_READ.into();
        wire.resource = target.clone();
        assert!(check_decision_for(wire, &tenant, &target, CatalogueAction::IntentRead).is_ok());
        let mut wire = decision();
        wire.action = INTENT_RECORD.into();
        wire.resource = target.clone();
        assert!(matches!(
            check_decision_for(wire, &tenant, &target, CatalogueAction::IntentRead),
            Err(Denial::WrongScope)
        ));
        let mut wire = decision();
        wire.action = INTENT_READ.into();
        wire.resource = intent_resource(INTENT_READ, [7; 32]).unwrap();
        assert!(matches!(
            check_decision_for(wire, &tenant, &target, CatalogueAction::IntentRead),
            Err(Denial::WrongScope)
        ));
        let client = Client::new("https://auth.example.test", AUD, n("arcum.local")).unwrap();
        assert!(matches!(
            client.application_intent_read(
                "fixture",
                &subject,
                &tenant,
                [6; 32],
                Proofs::default()
            ),
            Err(Denial::InvalidRequest)
        ));
    }

    #[test]
    fn regional_preflight_and_receipt_read_require_different_scope_and_echo() {
        use RegionalAction::{Preflight, ReceiptRead};
        let owner = n("owner");
        let subject = n("app-1");
        let client = Client::new("https://auth.example.test", AUD, n("arcum.local")).unwrap();
        for (action, other) in [(Preflight, ReceiptRead), (ReceiptRead, Preflight)] {
            let kind = CatalogueAction::Regional(action);
            let resource = action.resource([6; 32]).unwrap();
            assert_ne!(resource, other.resource([6; 32]).unwrap());
            assert_eq!(action.resource([0; 32]), Err(Denial::InvalidRequest));
            let mut pair = introspect();
            pair.scope = Some(other.as_str().into());
            assert_eq!(
                check_introspection_for(pair, &owner, &subject, AUD, 100, kind),
                Err(Denial::WrongScope)
            );
            let mut pair = introspect();
            pair.scope = Some(action.as_str().into());
            assert_eq!(
                check_introspection_for(pair, &owner, &subject, AUD, 100, kind),
                Ok(102)
            );
            let mut wire = decision();
            wire.action = other.as_str().into();
            wire.resource = resource.clone();
            assert!(matches!(
                check_decision_for(wire, &owner, &resource, kind),
                Err(Denial::WrongScope)
            ));
            for proofs in [
                Proofs::default(),
                Proofs {
                    introspect: Some("same"),
                    authorize: Some("same"),
                },
            ] {
                assert!(matches!(
                    client.regional_authorize(
                        "fixture",
                        &subject,
                        &owner,
                        (action, [6; 32]),
                        proofs
                    ),
                    Err(Denial::InvalidRequest)
                ));
            }
        }
    }

    #[test]
    fn workforce_actions_require_exact_scopes_resources_and_separate_proofs() {
        use WorkforceAction::*;
        let owner = n("owner");
        let subject = n("app-1");
        let client = Client::new("https://auth.example.test", AUD, n("arcum.local")).unwrap();
        for action in [
            Heartbeat,
            HeartbeatRead,
            WorkerRetire,
            WorkerEnroll,
            WorkerRead,
            Preview,
            Assign,
            Revoke,
            Receipt,
        ] {
            let kind = CatalogueAction::Workforce(action);
            assert_eq!(action.resource([0; 32]), Err(Denial::InvalidRequest));
            let resource = action.resource([1; 32]).unwrap();
            for proofs in [
                Proofs::default(),
                Proofs {
                    introspect: Some("one"),
                    authorize: None,
                },
                Proofs {
                    introspect: Some("one"),
                    authorize: Some("one"),
                },
            ] {
                assert!(matches!(
                    client.workforce_authorize("abc", &subject, &owner, (action, [1; 32]), proofs),
                    Err(Denial::InvalidRequest)
                ));
            }
            assert_eq!(
                check_introspection_for(introspect(), &owner, &subject, AUD, 100, kind),
                Err(Denial::WrongScope)
            );
            let mut input = introspect();
            input.scope = Some(action.as_str().into());
            assert_eq!(
                check_introspection_for(input, &owner, &subject, AUD, 100, kind),
                Ok(102)
            );
            for other in [
                Heartbeat,
                HeartbeatRead,
                WorkerRetire,
                WorkerEnroll,
                WorkerRead,
                Preview,
                Assign,
                Revoke,
                Receipt,
            ] {
                let mut wire = decision();
                wire.action = other.as_str().into();
                wire.resource = resource.clone();
                assert_eq!(
                    check_decision_for(wire, &owner, &resource, kind).is_ok(),
                    action == other
                );
            }
            let mut wire = decision();
            wire.action = action.as_str().into();
            wire.resource = action.resource([2; 32]).unwrap();
            assert_eq!(
                check_decision_for(wire, &owner, &resource, kind),
                Err(Denial::WrongScope)
            );
        }
    }

    #[test]
    fn origin_must_be_static_https_without_credentials_or_redirectable_path() {
        for url in [
            "http://auth.example.test",
            "https://user@auth.example.test",
            "https://auth.example.test/path",
            "https://auth.example.test/?forward=1",
            "https://auth.example.test/#frag",
            "//auth.example.test",
            "https://auth.example.test:0",
        ] {
            assert!(
                matches!(
                    Client::new(url, AUD, n("arcum.local")),
                    Err(Denial::InvalidConfiguration)
                ),
                "{url}"
            );
        }
        assert!(Client::new("https://auth.example.test:8443", AUD, n("arcum.local")).is_ok());
    }
    #[test]
    fn validates_native_health_before_credentials_are_sent() {
        let health = |storage: &str, bootstrapped, posture: &str, trust: &str| -> Health {
            serde_json::from_value(serde_json::json!({
                "status":"ok","storage":storage,"trust_domain":trust,
                "bootstrapped":bootstrapped,"posture":posture,"pqc":false,
            }))
            .unwrap()
        };
        let trust = n("arcum.local");
        assert!(check_health(health("ssdb-grid", true, "normal", "arcum.local"), &trust).is_ok());
        for bad in [
            health("sealed-file", true, "normal", "arcum.local"),
            health("ssdb-grid", false, "normal", "arcum.local"),
            health("ssdb-grid", true, "emergency", "arcum.local"),
            health("ssdb-grid", true, "normal", "other.local"),
        ] {
            assert_eq!(check_health(bad, &trust), Err(Denial::NotReady));
        }
    }
    #[test]
    fn denies_inactive_expired_or_wrong_subject() {
        let tenant = n("owner");
        let principal = n("app-1");
        assert_eq!(
            check_introspection(introspect(), &tenant, &principal, AUD, 101),
            Ok(102)
        );
        assert_eq!(
            check_introspection(introspect(), &tenant, &principal, AUD, 102),
            Err(Denial::Expired)
        );
        assert_eq!(
            check_introspection(introspect(), &n("other"), &principal, AUD, 101),
            Err(Denial::WrongSubject)
        );
        assert_eq!(
            check_introspection(introspect(), &tenant, &n("app-2"), AUD, 101),
            Err(Denial::WrongSubject)
        );
        let inactive = serde_json::from_str(r#"{"active":false}"#).unwrap();
        assert_eq!(
            check_introspection(inactive, &tenant, &principal, AUD, 101),
            Err(Denial::Inactive)
        );
    }
    #[test]
    fn denies_missing_wildcard_and_mixed_audiences_and_missing_exact_scope() {
        for aud in [
            None,
            Some(vec!["*".into()]),
            Some(vec![AUD.into(), "https://other.example.test".into()]),
        ] {
            let i = Introspection {
                aud,
                ..introspect()
            };
            assert_eq!(
                check_introspection(i, &n("owner"), &n("app-1"), AUD, 101),
                Err(Denial::WrongAudience)
            );
        }
        let wildcard = Introspection {
            scope: Some("mcp.*".into()),
            ..introspect()
        };
        assert_eq!(
            check_introspection(wildcard, &n("owner"), &n("app-1"), AUD, 101),
            Err(Denial::WrongScope)
        );
    }
    #[test]
    fn decision_must_match_exact_tenant_action_and_service_without_obligations() {
        let t = n("owner");
        let resource = resource_for(&key()).unwrap();
        assert_eq!(
            check_decision(decision(), &t, &resource).unwrap().id(),
            "dec_123"
        );
        assert_eq!(
            check_decision(
                DecisionWire {
                    effect: "deny".into(),
                    ..decision()
                },
                &t,
                &resource
            ),
            Err(Denial::Rejected)
        );
        assert_eq!(
            check_decision(
                DecisionWire {
                    obligations: vec!["unknown".into()],
                    ..decision()
                },
                &t,
                &resource
            ),
            Err(Denial::Rejected)
        );
        assert_eq!(
            check_decision(
                DecisionWire {
                    action: "mcp.horizon.catalogue.write".into(),
                    ..decision()
                },
                &t,
                &resource
            ),
            Err(Denial::WrongScope)
        );
        assert_eq!(
            check_decision(
                DecisionWire {
                    tenant: "other".into(),
                    ..decision()
                },
                &t,
                &resource
            ),
            Err(Denial::WrongScope)
        );
        assert_eq!(
            check_decision(decision(), &t, "horizon.catalogue/owner/EU1/shop/two/items"),
            Err(Denial::WrongScope)
        );
        assert_eq!(
            check_decision(
                DecisionWire {
                    id: String::new(),
                    ..decision()
                },
                &t,
                &resource
            ),
            Err(Denial::InvalidReply)
        );
    }
    #[test]
    fn scopes_do_not_allow_ambiguous_or_overlong_resources() {
        assert_eq!(
            resource_for(&key()).unwrap(),
            "horizon.catalogue/owner/EU1/shop/one/items"
        );
        assert!(Name::parse("EU1/other").is_err());
        let mut oversized = key();
        oversized.service = n(&"a".repeat(128));
        assert_eq!(resource_for(&oversized), Err(Denial::InvalidRequest));
    }
    #[test]
    fn refuses_oversized_or_reused_proofs_before_io() {
        let c = Client::new("https://auth.example.test", AUD, n("arcum.local")).unwrap();
        for (token, proofs) in [
            ("a\rb", Proofs::default()),
            (
                "at_a",
                Proofs {
                    introspect: Some("one"),
                    authorize: None,
                },
            ),
            (
                "at_a",
                Proofs {
                    introspect: Some("same"),
                    authorize: Some("same"),
                },
            ),
        ] {
            assert_eq!(
                c.catalogue_read(token, &n("app-1"), &key(), proofs),
                Err(Denial::InvalidRequest)
            );
        }
        let wide = "A".repeat(8193);
        assert_eq!(
            c.catalogue_read(
                "at_a",
                &n("app-1"),
                &key(),
                Proofs {
                    introspect: Some(&wide),
                    authorize: Some("separate")
                }
            ),
            Err(Denial::InvalidRequest)
        );
    }
}
