//! Checked HTTP serving-access boundary. No listener or forwarding. Access
//! here is separate from application-owned destination authorization.
use crate::gateway_manifest::Exposure;
use crate::gateway_scope::access_scope;
use horizon_auth::GatewayAction;
use horizon_core::catalogue::Name;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessClass {
    AnonymousRead,
    AppSession,
    OwnerPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Unavailable,
    StaleRequest,
}

#[derive(Debug, Eq, PartialEq)]
pub enum AccessRule {
    AnonymousRead,
    Authenticated {
        class: AccessClass,
        action: GatewayAction,
        resource: [u8; 32],
    },
}

/// Shape of the exact access check, not an authorization decision.
/// Never fall back to anonymous access for invalid supplied credentials.
pub fn access_rule(
    exposure: &Exposure,
    owner: &Name,
    signed_manifest_digest: [u8; 32],
    has_session: bool,
) -> Result<AccessRule, Error> {
    if signed_manifest_digest == [0; 32] {
        return Err(Error::Denied);
    }
    match (exposure, has_session) {
        (Exposure::AnonymousReadOnly, false) => Ok(AccessRule::AnonymousRead),
        (Exposure::AppAuthenticated { policy }, true) => Ok(AccessRule::Authenticated {
            class: AccessClass::AppSession,
            action: GatewayAction::AppAccess,
            resource: access_scope(owner, signed_manifest_digest, policy),
        }),
        (Exposure::OwnerRestricted { policy }, true) => Ok(AccessRule::Authenticated {
            class: AccessClass::OwnerPolicy,
            action: GatewayAction::OwnerAccess,
            resource: access_scope(owner, signed_manifest_digest, policy),
        }),
        _ => Err(Error::Denied),
    }
}

use crate::gateway_ingress::PublishedRequest;
use horizon_auth::{Client, Denial, GatewayDecision, Proofs};
use std::cell::Cell;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Facts from the established local application session, never raw headers
/// interpreted by the gateway. The configured Auth issuer verifies both proofs.
pub enum Caller<'a> {
    Anonymous,
    Session {
        tenant: &'a Name,
        principal: &'a Name,
        token: &'a str,
        proofs: Proofs<'a>,
    },
}

pub struct ApplicationGate {
    auth: Client,
}

/// Short-lived access evidence bound to one exact checked request instance.
/// This is not cloneable or reusable for a different request.
pub struct RequestAccess<'a> {
    request: &'a PublishedRequest<'a>,
    class: AccessClass,
    decision: Option<GatewayDecision>,
    window: AccessWindow,
}

#[derive(Default)]
struct AccessWindow {
    last_ms: Cell<u64>,
    closed: Cell<bool>,
    deadline: Option<Instant>,
}

impl AccessWindow {
    fn check(
        &self,
        now: Result<u64, Error>,
        monotonic: Instant,
        validate: impl FnOnce(u64) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        if self.closed.get() {
            return Err(Error::StaleRequest);
        }
        let result = now.and_then(|now| {
            if now == 0
                || now < self.last_ms.get()
                || self.deadline.is_some_and(|deadline| monotonic >= deadline)
            {
                return Err(Error::StaleRequest);
            }
            self.last_ms.set(now);
            validate(now)?;
            Ok(now)
        });
        if result.is_err() {
            self.closed.set(true);
        }
        result
    }
}

// Start is sampled before the wall clock. Round the wall observation up by
// one millisecond so truncation cannot lengthen the issuer's lifetime.
fn expiry_deadline(start: Instant, observed_ms: u64, expiry: SystemTime) -> Result<Instant, Error> {
    let upper_ms = observed_ms.checked_add(1).ok_or(Error::Unavailable)?;
    let upper_wall = UNIX_EPOCH
        .checked_add(Duration::from_millis(upper_ms))
        .ok_or(Error::Unavailable)?;
    let remaining = expiry
        .duration_since(upper_wall)
        .map_err(|_| Error::Denied)?;
    start.checked_add(remaining).ok_or(Error::Unavailable)
}

impl ApplicationGate {
    pub fn new(auth: Client) -> Self {
        Self { auth }
    }

    pub fn authorize<'a>(
        &self,
        request: &'a PublishedRequest<'a>,
        caller: Caller<'_>,
    ) -> Result<RequestAccess<'a>, Error> {
        let start = Instant::now();
        let observed = wall_ms()?;
        let (published, _, _) = request
            .selection(observed)
            .map_err(|_| Error::StaleRequest)?;
        let manifest = published.manifest();
        let owner = &manifest.route.owner;
        let rule = access_rule(
            &manifest.exposure,
            owner,
            published.digest(),
            matches!(&caller, Caller::Session { .. }),
        )?;
        let (class, decision) = match (rule, caller) {
            (AccessRule::AnonymousRead, Caller::Anonymous) => (AccessClass::AnonymousRead, None),
            (
                AccessRule::Authenticated {
                    class,
                    action,
                    resource,
                },
                Caller::Session {
                    tenant,
                    principal,
                    token,
                    proofs,
                },
            ) if tenant == owner => {
                let decision = self
                    .auth
                    .gateway_authorize(token, principal, tenant, (action, resource), proofs)
                    .map_err(auth_error)?;
                (class, Some(decision))
            }
            _ => return Err(Error::Denied),
        };
        let deadline = decision
            .as_ref()
            .map(|decision| {
                expiry_deadline(
                    start,
                    observed,
                    decision.valid_until().ok_or(Error::Unavailable)?,
                )
            })
            .transpose()?;
        let result = RequestAccess {
            request,
            class,
            decision,
            window: AccessWindow {
                last_ms: Cell::new(observed),
                closed: Cell::new(false),
                deadline,
            },
        };
        result.current()?;
        Ok(result)
    }
}

impl RequestAccess<'_> {
    pub fn class(&self) -> AccessClass {
        self.class
    }

    pub fn current(&self) -> Result<u64, Error> {
        self.window.check(wall_ms(), Instant::now(), |now| {
            self.request
                .selection(now)
                .map_err(|_| Error::StaleRequest)?;
            if self
                .decision
                .as_ref()
                .is_some_and(|decision| !decision.is_unexpired())
            {
                return Err(Error::Denied);
            }
            Ok(())
        })
    }

    /// Trusted local callers may inspect the exact request for advisory
    /// evaluation. This does not release the request to a backend.
    pub fn request(&self) -> &PublishedRequest<'_> {
        self.request
    }
}

fn auth_error(error: Denial) -> Error {
    match error {
        Denial::Unavailable
        | Denial::InvalidReply
        | Denial::NotReady
        | Denial::InvalidConfiguration => Error::Unavailable,
        _ => Error::Denied,
    }
}

fn wall_ms() -> Result<u64, Error> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    u64::try_from(duration.as_millis()).map_err(|_| Error::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_expiry_has_conservative_monotonic_deadline() {
        let start = Instant::now();
        let expiry = UNIX_EPOCH + Duration::from_secs(12);
        let deadline = expiry_deadline(start, 10_500, expiry).unwrap();
        assert_eq!(deadline.duration_since(start), Duration::from_millis(1499));
        let window = AccessWindow {
            last_ms: Cell::new(10_500),
            closed: Cell::new(false),
            deadline: Some(deadline),
        };
        assert_eq!(
            window.check(Ok(10_500), deadline - Duration::from_millis(1), |_| Ok(())),
            Ok(10_500)
        );
        assert_eq!(
            window.check(Ok(10_500), deadline, |_| Ok(())),
            Err(Error::StaleRequest)
        );
        assert_eq!(
            window.check(Ok(10_500), start, |_| Ok(())),
            Err(Error::StaleRequest)
        );
        assert_eq!(expiry_deadline(start, 12_000, expiry), Err(Error::Denied));
    }

    #[test]
    fn access_window_never_recovers_after_denial_or_clock_rollback() {
        let window = AccessWindow::default();
        assert_eq!(window.check(Ok(100), Instant::now(), |_| Ok(())), Ok(100));
        assert_eq!(
            window.check(Ok(101), Instant::now(), |_| Err(Error::Denied)),
            Err(Error::Denied)
        );
        assert_eq!(
            window.check(Ok(102), Instant::now(), |_| Ok(())),
            Err(Error::StaleRequest)
        );
        let window = AccessWindow::default();
        assert_eq!(window.check(Ok(100), Instant::now(), |_| Ok(())), Ok(100));
        assert_eq!(
            window.check(Ok(99), Instant::now(), |_| Ok(())),
            Err(Error::StaleRequest)
        );
        assert_eq!(
            window.check(Ok(101), Instant::now(), |_| Ok(())),
            Err(Error::StaleRequest)
        );
        let window = AccessWindow::default();
        assert_eq!(
            window.check(Err(Error::Unavailable), Instant::now(), |_| Ok(())),
            Err(Error::Unavailable)
        );
        assert_eq!(
            window.check(Ok(100), Instant::now(), |_| Ok(())),
            Err(Error::StaleRequest)
        );
    }

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    #[test]
    fn only_declared_anonymous_reads_can_skip_app_session_and_never_fallback() {
        let owner = name("a");
        let app = Exposure::AppAuthenticated {
            policy: name("customers"),
        };
        let restricted = Exposure::OwnerRestricted {
            policy: name("operators"),
        };
        assert_eq!(
            access_rule(&Exposure::AnonymousReadOnly, &owner, [1; 32], false),
            Ok(AccessRule::AnonymousRead)
        );
        for (mode, session) in [
            (app.clone(), false),
            (restricted.clone(), false),
            (Exposure::AnonymousReadOnly, true),
        ] {
            assert_eq!(
                access_rule(&mode, &owner, [1; 32], session),
                Err(Error::Denied)
            );
        }
        assert!(matches!(
            access_rule(&app, &owner, [1; 32], true),
            Ok(AccessRule::Authenticated {
                action: GatewayAction::AppAccess,
                class: AccessClass::AppSession,
                ..
            })
        ));
        assert!(matches!(
            access_rule(&restricted, &owner, [1; 32], true),
            Ok(AccessRule::Authenticated {
                action: GatewayAction::OwnerAccess,
                class: AccessClass::OwnerPolicy,
                ..
            })
        ));
    }

    #[test]
    fn exact_app_access_scope_changes_with_manifest_owner_and_policy() {
        let owner = name("a");
        let config = Exposure::AppAuthenticated {
            policy: name("customers"),
        };
        let baseline = access_rule(&config, &owner, [1; 32], true).unwrap();
        assert_ne!(
            baseline,
            access_rule(&config, &owner, [2; 32], true).unwrap()
        );
        assert_ne!(
            baseline,
            access_rule(&config, &name("b"), [1; 32], true).unwrap()
        );
        let replacement = Exposure::AppAuthenticated {
            policy: name("staff"),
        };
        assert_ne!(
            baseline,
            access_rule(&replacement, &owner, [1; 32], true).unwrap()
        );
        assert_eq!(
            access_rule(&config, &owner, [0; 32], true),
            Err(Error::Denied)
        );
    }
}
