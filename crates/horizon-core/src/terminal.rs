//! Terminal V4 enrollment boundary.
//!
//! Enrollment records that an application may ask the zonal runtime for
//! service. It does not replace, copy, or grant Ship permissions.
use crate::catalogue::{AppKey, Name, ZoneKey};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalRequest {
    pub tenant: Name,
    pub zone: Name,
    pub app: Name,
    pub deployment: Name,
    /// Set by the caller when the request would change Ship permissions.
    /// Horizon must refuse that request.
    pub ship_replaced: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalEnrollment {
    pub app: AppKey,
    pub ship_permissions_replaced: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalError {
    ShipReplaced,
}

pub fn enroll(request: TerminalRequest) -> Result<TerminalEnrollment, TerminalError> {
    if request.ship_replaced {
        return Err(TerminalError::ShipReplaced);
    }
    Ok(TerminalEnrollment {
        app: AppKey {
            zone: ZoneKey {
                tenant: request.tenant,
                zone: request.zone,
            },
            app: request.app,
            deployment: request.deployment,
        },
        ship_permissions_replaced: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    #[test]
    fn enrollment_leaves_ship_permissions_untouched() {
        let enrolled = enroll(TerminalRequest {
            tenant: name("owner"),
            zone: name("lab"),
            app: name("terminal-v4"),
            deployment: name("era"),
            ship_replaced: false,
        })
        .unwrap();
        assert!(!enrolled.ship_permissions_replaced);
        assert_eq!(enrolled.app.app.as_str(), "terminal-v4");
        assert_eq!(
            enroll(TerminalRequest {
                tenant: name("owner"),
                zone: name("lab"),
                app: name("terminal-v4"),
                deployment: name("era"),
                ship_replaced: true,
            }),
            Err(TerminalError::ShipReplaced)
        );
    }
}
