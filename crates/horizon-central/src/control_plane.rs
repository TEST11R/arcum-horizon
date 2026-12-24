//! Composition of the HZ-336 control-plane decisions.
//!
//! This does not dial Mini Horizon, Auth, Sentinel, or SSDB. Callers pass
//! observations they have already verified.
use horizon_core::{
    catalogue::Name,
    federation::{LinkBook, LinkError, LinkStatus, ZonePeer},
    planes::DeploymentPlanes,
    selection::{select, ProviderOffer, SelectError},
    terminal::{enroll, TerminalEnrollment, TerminalError, TerminalRequest},
};

use crate::require_catalogue_plane;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlError {
    CatalogueAudience,
    Link(LinkError),
    Selection(SelectError),
    Terminal(TerminalError),
}

pub fn catalogue_and_workforce_split(planes: &DeploymentPlanes) -> Result<(), ControlError> {
    require_catalogue_plane(&planes.catalogue.auth_audience, planes)
        .map_err(|_| ControlError::CatalogueAudience)?;
    if require_catalogue_plane(&planes.workforce.auth_audience, planes).is_ok() {
        return Err(ControlError::CatalogueAudience);
    }
    Ok(())
}

pub fn register_mini(
    book: &mut LinkBook,
    expected_tenant: &Name,
    peer: ZonePeer,
) -> Result<(), ControlError> {
    book.register(expected_tenant, peer)
        .map_err(ControlError::Link)
}

pub fn place_terminal(
    book: &LinkBook,
    request: TerminalRequest,
    offers: &[ProviderOffer],
) -> Result<(TerminalEnrollment, Name), ControlError> {
    let enrollment = enroll(request).map_err(ControlError::Terminal)?;
    match book.status(&enrollment.app.zone.tenant, &enrollment.app.zone.zone) {
        LinkStatus::Live => {}
        LinkStatus::Partitioned => return Err(ControlError::Link(LinkError::Partitioned)),
        LinkStatus::Unknown => return Err(ControlError::Link(LinkError::UnknownPeer)),
    }
    let provider = select(offers).map_err(ControlError::Selection)?.clone();
    Ok((enrollment, provider))
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::selection::ProviderOffer;

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    #[test]
    fn split_audiences_enroll_terminal_and_refuse_trust_failure() {
        let planes = DeploymentPlanes::era_lab();
        catalogue_and_workforce_split(&planes).unwrap();
        let mut book = LinkBook::new();
        register_mini(
            &mut book,
            &name("owner"),
            ZonePeer {
                tenant: name("owner"),
                zone: name("lab"),
                mini_id: name("mini-era"),
                generation: 1,
                identity: [7; 32],
            },
        )
        .unwrap();
        let request = TerminalRequest {
            tenant: name("owner"),
            zone: name("lab"),
            app: name("terminal-v4"),
            deployment: name("era"),
            ship_replaced: false,
        };
        let bad = [ProviderOffer {
            id: name("zone-a"),
            capacity: 1,
            sentinel_fresh: true,
            trust_failed: true,
            isolation_ok: true,
            audience_ok: true,
        }];
        assert_eq!(
            place_terminal(&book, request.clone(), &bad),
            Err(ControlError::Selection(SelectError::TrustFailed))
        );
        let ready = [ProviderOffer {
            id: name("zone-a"),
            capacity: 1,
            sentinel_fresh: true,
            trust_failed: false,
            isolation_ok: true,
            audience_ok: true,
        }];
        let (enrolled, provider) = place_terminal(&book, request, &ready).unwrap();
        assert!(!enrolled.ship_permissions_replaced);
        assert_eq!(provider.as_str(), "zone-a");
        book.partition(&name("owner"), &name("lab")).unwrap();
        let again = TerminalRequest {
            tenant: name("owner"),
            zone: name("lab"),
            app: name("terminal-v4"),
            deployment: name("era"),
            ship_replaced: false,
        };
        assert_eq!(
            place_terminal(&book, again, &ready),
            Err(ControlError::Link(LinkError::Partitioned))
        );
    }
}
