//! Private gateway administration. Control evidence alone is never enough;
//! metadata commits do not enable public serving or application execution.
use crate::{
    domain_control::VerifiedDomainControl,
    gateway_ingress::{CheckedHead, PublishedRequest},
    gateway_manifest::{ApprovedManifest, PublishedConfig},
    gateway_scope::{domain_scope, route_scope},
};
use horizon_auth::{Client, Denial, GatewayAction, GatewayDecision, Proofs};
use horizon_core::{
    catalogue::Name,
    gateway::PublicHost,
    gateway_fence::{GatewayFence, RouteKey},
};
use horizon_store::gateway_registry::{GatewayRegistry, Reservation, Transition};
use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_READBACK_MS: u64 = 500;

/// Pin freshness to the instant we started reading, not a timestamp assigned
/// after slow native replies. Neither widening nor retrying is implicit.
pub struct NativeReadWindow {
    started_at_ms: u64,
    clock: Instant,
}

impl NativeReadWindow {
    pub fn start() -> Result<Self, Error> {
        Ok(Self {
            started_at_ms: wall_ms()?,
            clock: Instant::now(),
        })
    }

    pub fn start_time_ms(&self) -> u64 {
        self.started_at_ms
    }

    pub(crate) fn started_clock(&self) -> Instant {
        self.clock
    }

    pub fn current_time(&self) -> Result<u64, Error> {
        let finished = wall_ms()?;
        check_read_window(self.started_at_ms, finished, self.clock.elapsed())?;
        Ok(finished)
    }
}

fn check_read_window(started: u64, finished: u64, elapsed: Duration) -> Result<(), Error> {
    if started == 0
        || elapsed > Duration::from_millis(MAX_READBACK_MS)
        || finished
            .checked_sub(started)
            .is_none_or(|age| age > MAX_READBACK_MS)
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Unavailable,
    Native(horizon_store::Error),
}

/// The trusted local operator obtains the principal from an independently
/// bound session. Do not populate it from request claims or forwarded headers.
pub struct Caller<'a> {
    pub principal: &'a Name,
    pub token: &'a str,
    pub proofs: Proofs<'a>,
}

pub enum RouteChange<'a> {
    Publish(ApprovedManifest<'a>),
    Withdraw { revision: u64 },
}

pub struct GatewayAdmin {
    tenant: Name,
    auth: Client,
    registry: GatewayRegistry,
    route_approval_key: [u8; 32],
}

impl GatewayAdmin {
    /// All settings, including the route signer, come from trusted local configuration.
    pub fn open(
        tenant: Name,
        auth: Client,
        endpoint: impl AsRef<Path>,
        route_approval_key: [u8; 32],
    ) -> Result<Self, Error> {
        if route_approval_key == [0; 32] {
            return Err(Error::Denied);
        }
        let registry = GatewayRegistry::open(endpoint).map_err(native_error)?;
        Ok(Self {
            tenant,
            auth,
            registry,
            route_approval_key,
        })
    }

    pub fn reserve(
        &self,
        caller: Caller<'_>,
        proof: &VerifiedDomainControl,
        row: NonZeroU64,
    ) -> Result<u64, Error> {
        let binding = self.domain_binding(proof)?;
        let decision = self.authorize(
            caller,
            GatewayAction::ReserveDomain,
            domain_scope(&self.tenant, &binding.host),
        )?;
        let [lookup, submit] = ids()?;
        self.registry
            .reserve_with_guard(
                lookup,
                submit,
                row,
                Reservation {
                    host: binding.host,
                    owner: &self.tenant,
                    proof_revision: binding.revision,
                    verified_until_ms: binding.verified_until_ms,
                },
                wall_ms()?,
                || current(&decision, Some(proof)),
            )
            .map_err(native_error)
    }

    pub fn renew(&self, caller: Caller<'_>, proof: &VerifiedDomainControl) -> Result<u64, Error> {
        let binding = self.domain_binding(proof)?;
        let decision = self.authorize(
            caller,
            GatewayAction::RenewDomain,
            domain_scope(&self.tenant, &binding.host),
        )?;
        self.update(
            &binding.host,
            decision,
            Transition::Renew {
                proof_revision: binding.revision,
                verified_until_ms: binding.verified_until_ms,
            },
            Some(proof),
            None,
        )
    }

    /// A distinct exact domain revocation grant is required.
    pub fn revoke(&self, caller: Caller<'_>, host: &PublicHost) -> Result<u64, Error> {
        let decision = self.authorize(
            caller,
            GatewayAction::RevokeDomain,
            domain_scope(&self.tenant, host),
        )?;
        self.update(host, decision, Transition::Revoke, None, None)
    }

    /// Store an exact configuration pointer, not permission to serve it.
    /// A later runtime binder must validate the approved configuration and
    /// fresh route evidence against this commitment.
    pub fn change_route(
        &self,
        caller: Caller<'_>,
        host: &PublicHost,
        route: RouteKey,
        change: RouteChange<'_>,
    ) -> Result<u64, Error> {
        let digest = route_scope(&self.tenant, host, &route);
        let (action, transition, deadline) = match change {
            RouteChange::Publish(approved) => {
                let (revision, config_digest, deadline) = approved_pointer(
                    &self.route_approval_key,
                    &self.tenant,
                    host,
                    &route,
                    &approved,
                    wall_ms()?,
                )?;
                (
                    GatewayAction::PublishRoute,
                    Transition::Publish {
                        route,
                        revision,
                        digest: config_digest,
                    },
                    Some(deadline),
                )
            }
            RouteChange::Withdraw { revision } => (
                GatewayAction::WithdrawRoute,
                Transition::Withdraw { route, revision },
                None,
            ),
        };
        let decision = self.authorize(caller, action, digest)?;
        self.update(host, decision, transition, None, deadline)
    }

    pub fn read_domain(
        &self,
        caller: Caller<'_>,
        host: &PublicHost,
    ) -> Result<Option<GatewayFence>, Error> {
        let decision = self.authorize(
            caller,
            GatewayAction::ReadDomain,
            domain_scope(&self.tenant, host),
        )?;
        disclose(&decision, || {
            let [locate, read] = ids()?;
            self.registry
                .read(locate, read, host, &self.tenant)
                .map(|record| record.map(|record| record.state().clone()))
                .map_err(native_error)
        })
    }

    /// Read the exact published configuration under a route-specific grant.
    /// Fresh readback is not a cached grant and cannot authorize forwarding.
    pub fn read_published<'a>(
        &self,
        caller: Caller<'_>,
        approved: &ApprovedManifest<'a>,
    ) -> Result<PublishedConfig<'a>, Error> {
        let route = &approved.manifest().route;
        let key = RouteKey {
            method: route.request.method,
            path: route.request.path.clone(),
        };
        let host = &route.request.host;
        approved_pointer(
            &self.route_approval_key,
            &self.tenant,
            host,
            &key,
            approved,
            wall_ms()?,
        )?;
        let decision = self.authorize(
            caller,
            GatewayAction::ReadRoute,
            route_scope(&self.tenant, host, &key),
        )?;
        disclose(&decision, || {
            let started = NativeReadWindow::start()?;
            if started.start_time_ms() >= route.expires_at_ms {
                return Err(Error::Denied);
            }
            let [locate, read] = ids()?;
            let stored = self
                .registry
                .read(locate, read, host, &self.tenant)
                .map_err(native_error)?
                .ok_or(Error::Denied)?;
            let finished_at = started.current_time()?;
            let published = approved
                .at_native_fence(&stored, &started)
                .map_err(|_| Error::Denied)?;
            published
                .gateway_snapshot(finished_at)
                .map_err(|_| Error::Denied)?;
            Ok(published)
        })
    }

    /// Bind the already parsed head to an authorized native observation.
    /// This orchestration does not perform backend access or forwarding.
    pub fn bind_checked_request<'a>(
        &self,
        caller: Caller<'_>,
        approved: &ApprovedManifest<'a>,
        head: CheckedHead,
        received_at_ms: u64,
        counted_body_bytes: u64,
    ) -> Result<PublishedRequest<'a>, Error> {
        let bounded = head
            .check_manifest(
                approved.manifest(),
                received_at_ms,
                wall_ms()?,
                counted_body_bytes,
            )
            .map_err(|_| Error::Denied)?;
        let publication = self.read_published(caller, approved)?;
        bounded
            .bind_publication(&publication, wall_ms()?)
            .map_err(|_| Error::Denied)
    }

    fn domain_binding(
        &self,
        proof: &VerifiedDomainControl,
    ) -> Result<horizon_core::gateway::DomainBinding, Error> {
        let binding = proof.binding(wall_ms()?).map_err(|_| Error::Denied)?;
        if binding.owner != self.tenant {
            return Err(Error::Denied);
        }
        Ok(binding)
    }

    fn authorize(
        &self,
        caller: Caller<'_>,
        action: GatewayAction,
        digest: [u8; 32],
    ) -> Result<GatewayDecision, Error> {
        self.auth
            .gateway_authorize(
                caller.token,
                caller.principal,
                &self.tenant,
                (action, digest),
                caller.proofs,
            )
            .map_err(|error| match error {
                Denial::Unavailable
                | Denial::InvalidReply
                | Denial::NotReady
                | Denial::InvalidConfiguration => Error::Unavailable,
                _ => Error::Denied,
            })
    }

    fn update(
        &self,
        host: &PublicHost,
        decision: GatewayDecision,
        action: Transition,
        proof: Option<&VerifiedDomainControl>,
        route_deadline: Option<u64>,
    ) -> Result<u64, Error> {
        if !current(&decision, proof) {
            return Err(Error::Denied);
        }
        let [locate, read, submit] = ids()?;
        let row = self
            .registry
            .read(locate, read, host, &self.tenant)
            .map_err(native_error)?
            .ok_or(Error::Denied)?;
        let revocation = matches!(action, Transition::Revoke);
        let until = row.state().claim().verified_until_ms;
        self.registry
            .apply_with_guard(submit, &row, action, wall_ms()?, || {
                current(&decision, proof)
                    && wall_ms().is_ok_and(|now| {
                        (revocation || now < until)
                            && route_deadline.is_none_or(|deadline| now < deadline)
                    })
            })
            .map_err(native_error)
    }
}

pub(super) fn approved_pointer(
    key: &[u8; 32],
    tenant: &Name,
    host: &PublicHost,
    route: &RouteKey,
    approved: &ApprovedManifest<'_>,
    now_ms: u64,
) -> Result<(u64, [u8; 32], u64), Error> {
    let approved_route = &approved.manifest().route;
    if &approved.authority != key
        || &approved_route.owner != tenant
        || &approved_route.request.host != host
        || approved_route.request.method != route.method
        || approved_route.request.path != route.path
        || now_ms >= approved_route.expires_at_ms
    {
        return Err(Error::Denied);
    }
    Ok((
        approved_route.revision,
        approved.digest(),
        approved_route.expires_at_ms,
    ))
}

fn disclose<T>(
    decision: &GatewayDecision,
    read: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    disclose_if(|| current(decision, None), read)
}

fn disclose_if<T>(
    current: impl Fn() -> bool,
    read: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if !current() {
        return Err(Error::Denied);
    }
    let result = read();
    if !current() {
        return Err(Error::Denied);
    }
    result
}

fn current(decision: &GatewayDecision, proof: Option<&VerifiedDomainControl>) -> bool {
    decision.is_unexpired()
        && proof.is_none_or(|proof| wall_ms().is_ok_and(|time| proof.check_current(time).is_ok()))
}

fn native_error(error: horizon_store::Error) -> Error {
    match error {
        horizon_store::Error::Scope => Error::Denied,
        horizon_store::Error::Unavailable => Error::Unavailable,
        _ => Error::Native(error),
    }
}

fn wall_ms() -> Result<u64, Error> {
    let delta = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    u64::try_from(delta.as_millis()).map_err(|_| Error::Unavailable)
}

fn ids<const N: usize>() -> Result<[[u8; 16]; N], Error> {
    let mut result = [[0; 16]; N];
    let mut distinct = BTreeSet::new();
    for id in &mut result {
        getrandom::fill(id).map_err(|_| Error::Unavailable)?;
        if *id == [0; 16] || !distinct.insert(*id) {
            return Err(Error::Unavailable);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn readback_never_looks_fresh_after_clock_rewind_or_native_delay() {
        assert_eq!(check_read_window(900, 900, Duration::ZERO), Ok(()));
        assert_eq!(
            check_read_window(900, 1_400, Duration::from_millis(500)),
            Ok(())
        );
        for (start, end, elapsed) in [
            (0, 1, 1),
            (900, 899, 1),
            (900, 1_401, 100),
            (900, 1_200, 501),
        ] {
            assert_eq!(
                check_read_window(start, end, Duration::from_millis(elapsed)),
                Err(Error::Unavailable)
            );
        }
    }

    #[test]
    fn expired_management_read_does_not_release_a_row_or_absence() {
        assert_eq!(
            disclose_if::<()>(|| false, || panic!("must not read")),
            Err(Error::Denied)
        );
        for data in [None, Some("route")] {
            let authorized = Cell::new(true);
            assert_eq!(
                disclose_if(
                    || authorized.get(),
                    || {
                        authorized.set(false);
                        Ok(data)
                    }
                ),
                Err(Error::Denied)
            );
        }
        assert_eq!(
            disclose_if(|| true, || Ok(Some("route"))),
            Ok(Some("route"))
        );
    }
}
