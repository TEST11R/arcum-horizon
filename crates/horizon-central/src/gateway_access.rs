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
