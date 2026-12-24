//! Composition of the HZ-336 control-plane decisions.
//!
//! This does not dial Mini Horizon, Auth, Sentinel, or SSDB. Callers pass
//! observations they have already verified.
use horizon_core::{
    catalogue::Name,
    dispatch::{Attempt, DispatchError, Dispatcher, Limits, Step},
    federation::{LinkBook, LinkError, LinkStatus, ZonePeer},
    planes::DeploymentPlanes,
    recovery::{classify, generation, Drift, ZoneReport},
    release_gate::{admit, PackagePin, ReleaseError},
    selection::{select, ProviderOffer, SelectError},
    terminal::{enroll, TerminalEnrollment, TerminalError, TerminalRequest},
};

use crate::require_catalogue_plane;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlError {
    CatalogueAudience,
    Dispatch(DispatchError),
    Link(LinkError),
    Release(ReleaseError),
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

pub fn plan_attempt(
    gate: &mut Dispatcher,
    limits: Limits,
    attempt: Attempt,
) -> Result<Step, ControlError> {
    gate.step(limits, attempt).map_err(ControlError::Dispatch)
}

pub fn zone_drift(book: &LinkBook, tenant: &Name, report: &ZoneReport) -> Drift {
    classify(book, tenant, report)
}

pub fn generation_drift(stored: u64, observed: u64, same_identity: bool) -> Drift {
    generation(stored, observed, same_identity)
}

pub fn admit_package(pin: PackagePin, failed: &[u8; 32]) -> Result<(), ControlError> {
    admit(pin, failed).map_err(ControlError::Release)
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::dispatch::{Attempt, DispatchError, Dispatcher, Limits, Report};
    use horizon_core::recovery::{Drift, ZoneReport};
    use horizon_core::release_gate::{PackagePin, ReleaseError};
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

    #[test]
    fn dispatch_recovery_and_release_fail_closed() {
        let mut gate = Dispatcher::new();
        let limits = Limits {
            max_attempts: 2,
            timeout_ms: 200,
        };
        assert_eq!(
            plan_attempt(
                &mut gate,
                limits,
                Attempt {
                    id: 1,
                    timeout_ms: 50,
                    report: Report::Unknown,
                },
            ),
            Err(ControlError::Dispatch(DispatchError::Unknown))
        );
        let book = LinkBook::new();
        let report = ZoneReport {
            zone: name("missing"),
            generation: 1,
            identity: [3; 32],
        };
        assert_eq!(zone_drift(&book, &name("owner"), &report), Drift::Unknown);
        assert_eq!(generation_drift(2, 1, true), Drift::Stale);
        let pin = PackagePin {
            digest: [4; 32],
            previous: [0; 32],
            signature_present: false,
            rollback: false,
        };
        assert_eq!(
            admit_package(pin, &[9; 32]),
            Err(ControlError::Release(ReleaseError::Unsigned))
        );
    }
}
