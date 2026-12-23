#![forbid(unsafe_code)]
//! Central's non-listening service catalogue read boundary. It composes the
//! real Auth HTTP client and the native SSDB store; it does not dispatch.
#[cfg(target_os = "linux")]
pub mod announcement;
#[cfg(target_os = "linux")]
pub mod application_submission;
#[cfg(target_os = "linux")]
pub mod backup_preflight;
#[cfg(target_os = "linux")]
pub mod collector_package;
#[cfg(target_os = "linux")]
pub mod collector_process;
#[cfg(all(test, target_os = "linux"))]
mod collector_process_tests;
#[cfg(target_os = "linux")]
pub mod collector_release;
#[cfg(target_os = "linux")]
pub mod components;
#[cfg(target_os = "linux")]
pub mod deployment;
#[cfg(target_os = "linux")]
mod deployment_scope;
#[cfg(target_os = "linux")]
pub mod domain_control;
#[cfg(target_os = "linux")]
pub mod gateway_access;
#[cfg(target_os = "linux")]
pub mod gateway_admin;
#[cfg(target_os = "linux")]
pub mod gateway_budget;
#[cfg(target_os = "linux")]
pub mod gateway_ingress;
#[cfg(target_os = "linux")]
pub mod gateway_manifest;
#[cfg(target_os = "linux")]
pub mod gateway_scope;
#[cfg(target_os = "linux")]
pub mod intent_input;
#[cfg(target_os = "linux")]
pub mod intent_recovery;
#[cfg(target_os = "linux")]
pub mod intent_signature;
#[cfg(target_os = "linux")]
pub mod intent_writer;
#[cfg(target_os = "linux")]
pub mod managed_submission;
#[cfg(target_os = "linux")]
pub mod migration_checkpoint;
#[cfg(target_os = "linux")]
pub mod operator;
#[cfg(target_os = "linux")]
pub mod operator_plan;
#[cfg(target_os = "linux")]
pub mod regional_advisory;
#[cfg(target_os = "linux")]
pub mod release;
#[cfg(target_os = "linux")]
pub mod release_staging;
#[cfg(target_os = "linux")]
pub mod release_transition;
pub mod supervisor;
pub mod control_plane;
pub mod panel_document;
#[cfg(target_os = "linux")]
pub mod v2_readback;
#[cfg(target_os = "linux")]
pub mod zone_catalogue;
#[cfg(target_os = "linux")]
pub mod zone_policy;

use horizon_auth::{Client, Denial, Proofs};
use horizon_core::{
    advisory::{CurrentService, OperationName, OperationSelection},
    catalogue::{AppKey, Name, NamedServices, Protocol, ServiceKey, MAX_NAMED_SERVICES},
};
use horizon_store::{Manifest, Store, Stored};
use std::{collections::BTreeSet, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    Denied,
    Unavailable,
}

/// Catalogue configuration may name only the catalogue plane. A workforce
/// audience is not a catalogue read. This does not call Auth or SSDB.
pub fn require_catalogue_plane(
    audience: &str,
    planes: &horizon_core::planes::DeploymentPlanes,
) -> Result<(), ReadError> {
    horizon_core::planes::catalogue_audience_on_plane(audience, planes)
        .map_err(|_| ReadError::Denied)
}

#[derive(Debug, Eq, PartialEq)]
pub struct CatalogueEntry {
    pub revision: i64,
    pub manifest: Manifest,
}

/// The caller chooses the exact service and provides two request-specific proofs.
pub struct NamedCatalogueRead<'a> {
    pub key: &'a ServiceKey,
    pub proofs: Proofs<'a>,
}

/// An exact named observation, not a complete or atomic membership snapshot.
#[derive(Debug, Eq, PartialEq)]
pub struct NamedCatalogueEntry {
    pub key: ServiceKey,
    pub active: Option<CatalogueEntry>,
}

/// A fact about one exact directory revision, not a reusable authorization.
#[derive(Debug, Eq, PartialEq)]
pub struct ListedOperation {
    operation: OperationName,
    protocol: Protocol,
    revision: u64,
}

impl ListedOperation {
    pub fn operation(&self) -> &OperationName {
        &self.operation
    }

    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
}

pub struct Catalogue {
    tenant: Name,
    auth: Client,
    store: Store,
}

impl Catalogue {
    /// Auth origin, trust domain, tenant and private SSDB profile must all
    /// come from Central's operator configuration, not request parameters.
    pub fn open(tenant: Name, auth: Client, endpoint: impl AsRef<Path>) -> Result<Self, ReadError> {
        let store = Store::open(tenant.clone(), endpoint).map_err(|_| ReadError::Unavailable)?;
        Ok(Self {
            tenant,
            auth,
            store,
        })
    }

    /// Explicit operator opt-in for a fresh membership-aware private Rack.
    /// Normal six-column deployments remain on the existing interface.
    pub fn open_membership(
        tenant: Name,
        auth: Client,
        endpoint: impl AsRef<Path>,
    ) -> Result<Self, ReadError> {
        let store =
            Store::open_membership(tenant.clone(), endpoint).map_err(|_| ReadError::Unavailable)?;
        Ok(Self {
            tenant,
            auth,
            store,
        })
    }

    /// The caller supplies the expected principal from an independently bound
    /// application session. This method does not mint or authenticate sessions.
    /// Neither an Auth allow nor metadata is a destination execution grant.
    pub fn read(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
    ) -> Result<Option<CatalogueEntry>, ReadError> {
        self.read_with(token, principal, key, proofs, &|| true, catalogue_entry)
    }

    /// Resolve a declared operation under the existing catalogue-read grant
    /// and a pinned revision. This neither accepts payload bytes nor grants
    /// execution. Missing, withdrawn or nonmatching metadata returns None
    /// only after a scoped, unexpired Auth decision.
    pub fn lookup_operation(
        &self,
        token: &str,
        principal: &Name,
        selector: OperationSelection<'_>,
        proofs: Proofs<'_>,
    ) -> Result<Option<ListedOperation>, ReadError> {
        if !selector.is_well_formed() {
            return Err(ReadError::Denied);
        }
        self.read_with(token, principal, selector.key, proofs, &|| true, |row| {
            listed_operation(row.current_service(), &selector)
        })
    }

    /// Compare the entire exact active definition from native SSDB to the
    /// independently signed policy. A same-revision disagreement is denied.
    #[cfg(target_os = "linux")]
    pub(crate) fn lookup_exact_operation_while(
        &self,
        token: &str,
        principal: &Name,
        selector: OperationSelection<'_>,
        proofs: Proofs<'_>,
        expected: &CurrentService<'_>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<ListedOperation>, ReadError> {
        if !expected.lists(&selector) {
            return Err(ReadError::Denied);
        }
        self.read_with(token, principal, selector.key, proofs, allowed, |row| {
            matching_listed_operation(row.current_service(), &selector, expected)
        })
    }

    /// Read explicit names and return observations in request order. Obtain
    /// every exact read decision before native I/O and return nothing if any
    /// grant fails, expires or any native read fails. This does not enumerate
    /// the app or freeze the independent underlying reads at one revision.
    pub fn read_named_services(
        &self,
        token: &str,
        principal: &Name,
        requests: &[NamedCatalogueRead<'_>],
    ) -> Result<Vec<NamedCatalogueEntry>, ReadError> {
        if !(1..=MAX_NAMED_SERVICES).contains(&requests.len()) {
            return Err(ReadError::Denied);
        }
        let keys: Vec<_> = requests.iter().map(|item| item.key).collect();
        let selection = NamedServices::new(&keys).map_err(|_| ReadError::Denied)?;
        check_named_proofs(requests)?;
        let rows = gated_named(
            &self.tenant,
            &selection,
            |i, key| {
                self.auth
                    .catalogue_read(
                        token,
                        principal,
                        key,
                        Proofs {
                            introspect: requests[i].proofs.introspect,
                            authorize: requests[i].proofs.authorize,
                        },
                    )
                    .map_err(auth_error)
            },
            |permit| permit.is_unexpired(),
            |allowed| {
                self.store
                    .read_named_while(&selection, &named_read_ids(requests.len())?, allowed)
                    .map_err(|_| ReadError::Unavailable)
            },
        )?;
        if rows.len() != requests.len() {
            return Err(ReadError::Unavailable);
        }
        Ok(rows
            .into_iter()
            .zip(keys)
            .map(|(row, key)| NamedCatalogueEntry {
                key: key.clone(),
                active: row.and_then(catalogue_entry),
            })
            .collect())
    }

    /// Observe the last committed fence for an exact deployment. The caller
    /// binds the principal independently and needs the separate revision-read
    /// permission, even when no fence exists. No service metadata, digest,
    /// row id, or authority to mutate accompanies this observation.
    pub fn read_deployment_revision(
        &self,
        token: &str,
        principal: &Name,
        app: &AppKey,
        proofs: Proofs<'_>,
    ) -> Result<Option<i64>, ReadError> {
        gated_scope(
            &self.tenant,
            &app.zone.tenant,
            || {
                self.auth
                    .catalogue_revision_read(token, principal, app, proofs)
                    .map_err(auth_error)
            },
            |decision| decision.is_unexpired(),
            || {
                let [locate, read] = fresh_ids()?;
                self.store
                    .read_fenced_revision(locate, read, app)
                    .map_err(|_| ReadError::Unavailable)
            },
        )
    }

    /// Returns only active names from one native Match, under a deployment-
    /// specific membership grant. Empty is disclosed only after authorization.
    pub fn read_deployment_membership(
        &self,
        token: &str,
        principal: &Name,
        app: &AppKey,
        proofs: Proofs<'_>,
    ) -> Result<Vec<Name>, ReadError> {
        gated_scope(
            &self.tenant,
            &app.zone.tenant,
            || {
                self.auth
                    .catalogue_membership_read(token, principal, app, proofs)
                    .map_err(auth_error)
            },
            |decision| decision.is_unexpired(),
            || {
                let [request_id, _] = fresh_ids()?;
                self.store
                    .read_membership(request_id, app)
                    .map(Some)
                    .map_err(|_| ReadError::Unavailable)
            },
        )?
        .ok_or(ReadError::Unavailable)
    }

    fn read_with<T>(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
        allowed: &dyn Fn() -> bool,
        project: impl FnOnce(Stored) -> Option<T>,
    ) -> Result<Option<T>, ReadError> {
        gated_scope_with_permit(
            &self.tenant,
            &key.app.zone.tenant,
            || {
                if !allowed() {
                    return Err(ReadError::Denied);
                }
                self.auth
                    .catalogue_read(token, principal, key, proofs)
                    .map_err(auth_error)
            },
            |decision| decision.is_unexpired() && allowed(),
            |decision| {
                let [locate, read] = fresh_ids()?;
                let stored = self
                    .store
                    .read_while(locate, read, key, &|| decision.is_unexpired() && allowed())
                    .map_err(|err| match err {
                        horizon_store::Error::Rejected => ReadError::Denied,
                        _ => ReadError::Unavailable,
                    })?;
                Ok(stored.and_then(project))
            },
        )
    }
}

fn catalogue_entry(row: Stored) -> Option<CatalogueEntry> {
    row.manifest().map(|manifest| CatalogueEntry {
        revision: row.revision(),
        manifest: manifest.clone(),
    })
}

fn check_named_proofs(requests: &[NamedCatalogueRead<'_>]) -> Result<(), ReadError> {
    let mut seen = BTreeSet::new();
    for request in requests {
        for proof in [request.proofs.introspect, request.proofs.authorize] {
            if !seen.insert(proof.ok_or(ReadError::Denied)?) {
                return Err(ReadError::Denied);
            }
        }
    }
    Ok(())
}

fn named_read_ids(count: usize) -> Result<Vec<[[u8; 16]; 2]>, ReadError> {
    let ids = (0..count)
        .map(|_| fresh_ids())
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = BTreeSet::new();
    if ids.iter().flatten().any(|id| !seen.insert(id)) {
        return Err(ReadError::Unavailable);
    }
    Ok(ids)
}

fn gated_named<D, T>(
    tenant: &Name,
    selection: &NamedServices<'_>,
    authorize: impl Fn(usize, &ServiceKey) -> Result<D, ReadError>,
    live: impl Fn(&D) -> bool,
    load: impl FnOnce(&dyn Fn() -> bool) -> Result<T, ReadError>,
) -> Result<T, ReadError> {
    if tenant != &selection.app().zone.tenant {
        return Err(ReadError::Denied);
    }
    let permits = selection
        .keys()
        .iter()
        .enumerate()
        .map(|(index, key)| authorize(index, key))
        .collect::<Result<Vec<_>, _>>()?;
    let allowed = || permits.iter().all(&live);
    if !allowed() {
        return Err(ReadError::Denied);
    }
    let result = load(&allowed);
    if !allowed() {
        return Err(ReadError::Denied);
    }
    result
}

fn listed_operation(
    service: Option<CurrentService<'_>>,
    selector: &OperationSelection<'_>,
) -> Option<ListedOperation> {
    let current = service.filter(|service| service.lists(selector))?;
    Some(ListedOperation {
        operation: selector.operation.clone(),
        protocol: current.protocol,
        revision: current.revision,
    })
}

#[cfg(target_os = "linux")]
fn matching_listed_operation(
    observed: Option<CurrentService<'_>>,
    selector: &OperationSelection<'_>,
    expected: &CurrentService<'_>,
) -> Option<ListedOperation> {
    listed_operation(
        observed.filter(|current| expected.same_definition(current)),
        selector,
    )
}

fn auth_error(error: Denial) -> ReadError {
    match error {
        Denial::InvalidConfiguration
        | Denial::Unavailable
        | Denial::InvalidReply
        | Denial::NotReady => ReadError::Unavailable,
        _ => ReadError::Denied,
    }
}

fn fresh_ids() -> Result<[[u8; 16]; 2], ReadError> {
    let mut locate = [0; 16];
    let mut read = [0; 16];
    getrandom::fill(&mut locate)
        .and_then(|()| getrandom::fill(&mut read))
        .map_err(|_| ReadError::Unavailable)?;
    if locate == read || locate == [0; 16] || read == [0; 16] {
        return Err(ReadError::Unavailable);
    }
    Ok([locate, read])
}

#[cfg(test)]
fn gated<D, T>(
    tenant: &Name,
    key: &ServiceKey,
    authorize: impl FnOnce() -> Result<D, ReadError>,
    current: impl Fn(&D) -> bool,
    load: impl FnOnce() -> Result<Option<T>, ReadError>,
) -> Result<Option<T>, ReadError> {
    gated_scope(tenant, &key.app.zone.tenant, authorize, current, load)
}

fn gated_scope<D, T>(
    tenant: &Name,
    requested_tenant: &Name,
    authorize: impl FnOnce() -> Result<D, ReadError>,
    current: impl Fn(&D) -> bool,
    load: impl FnOnce() -> Result<Option<T>, ReadError>,
) -> Result<Option<T>, ReadError> {
    gated_scope_with_permit(tenant, requested_tenant, authorize, current, |_| load())
}

fn gated_scope_with_permit<D, T>(
    tenant: &Name,
    requested_tenant: &Name,
    authorize: impl FnOnce() -> Result<D, ReadError>,
    current: impl Fn(&D) -> bool,
    load: impl FnOnce(&D) -> Result<Option<T>, ReadError>,
) -> Result<Option<T>, ReadError> {
    if tenant != requested_tenant {
        return Err(ReadError::Denied);
    }
    let decision = authorize()?;
    if !current(&decision) {
        return Err(ReadError::Denied);
    }
    let result = load(&decision);
    if !current(&decision) {
        return Err(ReadError::Denied);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::catalogue::{AppKey, ZoneKey};
    use std::cell::Cell;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn key() -> ServiceKey {
        ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: name("a"),
                    zone: name("EU1"),
                },
                app: name("shop"),
                deployment: name("one"),
            },
            service: name("items"),
        }
    }

    #[test]
    fn named_read_requires_all_grants_before_io_and_hides_partial_results() {
        let first = key();
        let mut second = first.clone();
        second.service = name("notes");
        let selected = NamedServices::new(&[&second, &first]).unwrap();
        let tenant = &first.app.zone.tenant;
        let reached = Cell::new(0);
        let load = |_: &dyn Fn() -> bool| -> Result<Vec<Option<i64>>, ReadError> {
            panic!("no native read until all decisions are granted and unexpired");
        };
        assert_eq!(
            gated_named(
                &name("foreign"),
                &selected,
                |_, _| -> Result<(), ReadError> { panic!("do not authorize across tenants") },
                |_| true,
                load
            ),
            Err(ReadError::Denied)
        );
        assert_eq!(
            gated_named(
                tenant,
                &selected,
                |i, key| {
                    reached.set(reached.get() + 1);
                    assert_eq!(key, selected.keys()[i]);
                    if i == 0 {
                        Ok(i)
                    } else {
                        Err(ReadError::Denied)
                    }
                },
                |_| true,
                load
            ),
            Err(ReadError::Denied)
        );
        assert_eq!(reached.get(), 2);
        assert_eq!(
            gated_named(tenant, &selected, |i, _| Ok(i), |i| *i == 0, load),
            Err(ReadError::Denied)
        );
        let fresh = Cell::new(true);
        assert_eq!(
            gated_named(
                tenant,
                &selected,
                |i, _| Ok(i),
                |i| *i == 0 || fresh.get(),
                |allowed| {
                    assert!(allowed());
                    fresh.set(false);
                    assert!(!allowed());
                    Ok(vec![Some(4), None])
                }
            ),
            Err(ReadError::Denied)
        );
        assert_eq!(
            gated_named(
                tenant,
                &selected,
                |_, _| Ok(()),
                |_| true,
                |_| -> Result<Vec<Option<i64>>, ReadError> { Err(ReadError::Unavailable) }
            ),
            Err(ReadError::Unavailable)
        );
        assert_eq!(
            gated_named(
                tenant,
                &selected,
                |_, _| Ok(()),
                |_| true,
                |allowed| {
                    assert!(allowed());
                    Ok(vec![None, Some(4)])
                }
            ),
            Ok(vec![None, Some(4)])
        );
    }

    #[test]
    fn named_reads_require_distinct_proofs_including_across_services() {
        let key = key();
        let make = |i, a| NamedCatalogueRead {
            key: &key,
            proofs: Proofs {
                introspect: i,
                authorize: a,
            },
        };
        assert_eq!(
            check_named_proofs(&[make(Some("i1"), Some("a1")), make(Some("i2"), Some("a2"))]),
            Ok(())
        );
        assert_eq!(
            check_named_proofs(&[make(Some("i1"), None)]),
            Err(ReadError::Denied)
        );
        assert_eq!(
            check_named_proofs(&[make(Some("i1"), Some("i1"))]),
            Err(ReadError::Denied)
        );
        assert_eq!(
            check_named_proofs(&[make(Some("i1"), Some("a1")), make(Some("a1"), Some("a2"))]),
            Err(ReadError::Denied)
        );
        let ids = named_read_ids(8).unwrap();
        assert_eq!(ids.iter().flatten().collect::<BTreeSet<_>>().len(), 16);
    }

    #[test]
    fn deployment_revision_gate_checks_scope_and_hides_expired_values_and_absence() {
        let own = name("owner");
        let foreign = name("foreign");
        let not_called =
            || -> Result<(), ReadError> { panic!("must not authorize a foreign tenant") };
        let not_loaded =
            || -> Result<Option<i64>, ReadError> { panic!("must not load without authorization") };
        assert_eq!(
            gated_scope(&own, &foreign, not_called, |_| true, not_loaded),
            Err(ReadError::Denied)
        );
        assert_eq!(
            gated_scope(
                &own,
                &own,
                || Err(ReadError::Denied),
                |_: &()| true,
                not_loaded
            ),
            Err(ReadError::Denied)
        );
        for observed in [None, Some(4)] {
            let fresh = Cell::new(true);
            assert_eq!(
                gated_scope(
                    &own,
                    &own,
                    || Ok(()),
                    |_| fresh.get(),
                    || {
                        fresh.set(false);
                        Ok(observed)
                    }
                ),
                Err(ReadError::Denied)
            );
            assert_eq!(
                gated_scope(&own, &own, || Ok(()), |_| true, || Ok(observed)),
                Ok(observed)
            );
        }
    }

    #[test]
    fn directory_requires_exact_version_protocol_operation_and_size() {
        let key = key();
        let op = OperationName::parse("GET /items").unwrap();
        let removed = OperationName::parse("POST /items").unwrap();
        let operations = [op.clone()].into_iter().collect();
        let current = || CurrentService {
            key: &key,
            operations: &operations,
            protocol: Protocol::Http,
            revision: 2,
            max_payload_bytes: 64,
        };
        let exact = OperationSelection {
            key: &key,
            operation: &op,
            protocol: Protocol::Http,
            revision: 2,
            payload_bytes: 64,
        };
        let result = listed_operation(Some(current()), &exact).unwrap();
        #[cfg(target_os = "linux")]
        {
            assert!(matching_listed_operation(Some(current()), &exact, &current()).is_some());
            let other_operations = [op.clone(), removed.clone()].into_iter().collect();
            for changed in [
                CurrentService {
                    operations: &other_operations,
                    ..current()
                },
                CurrentService {
                    max_payload_bytes: 128,
                    ..current()
                },
            ] {
                assert!(changed.lists(&exact));
                assert!(matching_listed_operation(Some(changed), &exact, &current()).is_none());
            }
        }
        assert_eq!(result.operation(), &op);
        assert_eq!(result.protocol(), Protocol::Http);
        assert_eq!(result.revision(), 2);
        let mut other = key.clone();
        other.app.deployment = name("different");
        for selector in [
            OperationSelection {
                revision: 1,
                ..exact
            },
            OperationSelection {
                revision: 0,
                ..exact
            },
            OperationSelection {
                revision: u64::MAX,
                ..exact
            },
            OperationSelection {
                protocol: Protocol::Mcp,
                ..exact
            },
            OperationSelection {
                payload_bytes: 65,
                ..exact
            },
            OperationSelection {
                operation: &removed,
                ..exact
            },
            OperationSelection {
                key: &other,
                ..exact
            },
        ] {
            assert!(listed_operation(Some(current()), &selector).is_none());
        }
        assert!(listed_operation(None, &exact).is_none());
    }

    #[test]
    fn resolved_metadata_is_discarded_if_authorization_expires_during_load() {
        let key = key();
        let op = OperationName::parse("GET /items").unwrap();
        let operations = [op.clone()].into_iter().collect();
        let live = Cell::new(true);
        let result = gated(
            &key.app.zone.tenant,
            &key,
            || Ok(()),
            |_| live.get(),
            || {
                live.set(false);
                Ok(listed_operation(
                    Some(CurrentService {
                        key: &key,
                        operations: &operations,
                        protocol: Protocol::Http,
                        revision: 3,
                        max_payload_bytes: 64,
                    }),
                    &OperationSelection {
                        key: &key,
                        operation: &op,
                        protocol: Protocol::Http,
                        revision: 3,
                        payload_bytes: 0,
                    },
                ))
            },
        );
        assert_eq!(result, Err(ReadError::Denied));
    }

    #[test]
    fn wrong_tenant_stops_before_auth_and_storage() {
        let result: Result<Option<()>, _> = gated(
            &name("b"),
            &key(),
            || -> Result<(), ReadError> { panic!("must not call Auth") },
            |_| true,
            || panic!("must not read SSDB"),
        );
        assert_eq!(result, Err(ReadError::Denied));
    }

    #[test]
    fn auth_failure_stops_before_storage() {
        for err in [ReadError::Denied, ReadError::Unavailable] {
            let denied = gated(
                &name("a"),
                &key(),
                || Err::<(), _>(err),
                |_| true,
                || -> Result<Option<()>, _> { panic!("must not read SSDB") },
            );
            assert_eq!(denied, Err(err));
        }
    }

    #[test]
    fn expired_decision_cannot_release_an_entry_or_an_absence() {
        let before = gated(
            &name("a"),
            &key(),
            || Ok(()),
            |_| false,
            || -> Result<Option<()>, _> { panic!("must not read SSDB") },
        );
        assert_eq!(before, Err(ReadError::Denied));
        for reply in [Some("entry"), None] {
            let valid = Cell::new(true);
            let after = gated(
                &name("a"),
                &key(),
                || Ok(()),
                |_| valid.get(),
                || {
                    valid.set(false);
                    Ok(reply)
                },
            );
            assert_eq!(after, Err(ReadError::Denied));
        }
    }

    #[test]
    fn fresh_auth_precedes_storage_and_storage_failure_stays_closed() {
        let authorized = Cell::new(false);
        let result = gated(
            &name("a"),
            &key(),
            || {
                authorized.set(true);
                Ok(())
            },
            |_| true,
            || {
                assert!(authorized.get());
                Ok(Some("entry"))
            },
        );
        assert_eq!(result, Ok(Some("entry")));
        assert_eq!(
            gated::<_, ()>(
                &name("a"),
                &key(),
                || Ok(()),
                |_| true,
                || Err(ReadError::Unavailable)
            ),
            Err(ReadError::Unavailable)
        );
    }

    #[test]
    fn catalogue_plane_rejects_the_workforce_audience() {
        let planes = horizon_core::planes::DeploymentPlanes::era_lab();
        assert_eq!(
            super::require_catalogue_plane(&planes.catalogue.auth_audience, &planes),
            Ok(())
        );
        assert_eq!(
            super::require_catalogue_plane(&planes.workforce.auth_audience, &planes),
            Err(ReadError::Denied)
        );
        assert_eq!(
            super::require_catalogue_plane("https://central.arcum.local/other", &planes),
            Err(ReadError::Denied)
        );
    }
}
