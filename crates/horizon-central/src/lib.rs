#![forbid(unsafe_code)]
//! Central's non-listening service catalogue read boundary. It composes the
//! real Auth HTTP client and the native SSDB store; it does not dispatch.
#[cfg(target_os = "linux")]
pub mod announcement;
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
pub mod release;
pub mod supervisor;

use horizon_auth::{Client, Denial, Proofs};
use horizon_core::{
    advisory::{CurrentService, OperationName, OperationSelection},
    catalogue::{AppKey, Name, Protocol, ServiceKey},
};
use horizon_store::{Manifest, Store, Stored};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    Denied,
    Unavailable,
}

#[derive(Debug, Eq, PartialEq)]
pub struct CatalogueEntry {
    pub revision: i64,
    pub manifest: Manifest,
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
        self.read_with(token, principal, key, proofs, |row| {
            row.manifest().map(|manifest| CatalogueEntry {
                revision: row.revision(),
                manifest: manifest.clone(),
            })
        })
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
        self.read_with(token, principal, selector.key, proofs, |row| {
            listed_operation(row.current_service(), &selector)
        })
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

    fn read_with<T>(
        &self,
        token: &str,
        principal: &Name,
        key: &ServiceKey,
        proofs: Proofs<'_>,
        project: impl FnOnce(Stored) -> Option<T>,
    ) -> Result<Option<T>, ReadError> {
        gated(
            &self.tenant,
            key,
            || {
                self.auth
                    .catalogue_read(token, principal, key, proofs)
                    .map_err(auth_error)
            },
            |decision| decision.is_unexpired(),
            || {
                let [locate, read] = fresh_ids()?;
                let stored = self
                    .store
                    .read(locate, read, key)
                    .map_err(|_| ReadError::Unavailable)?;
                Ok(stored.and_then(project))
            },
        )
    }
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
    if tenant != requested_tenant {
        return Err(ReadError::Denied);
    }
    let decision = authorize()?;
    if !current(&decision) {
        return Err(ReadError::Denied);
    }
    let result = load();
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
}
