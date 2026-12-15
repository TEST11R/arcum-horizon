#![forbid(unsafe_code)]
//! Central's non-listening service catalogue read boundary. It composes the
//! real Auth HTTP client and the native SSDB store; it does not dispatch.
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
use horizon_core::catalogue::{Name, ServiceKey};
use horizon_store::{Manifest, Store};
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
                Ok(stored.and_then(|row| {
                    row.manifest().map(|manifest| CatalogueEntry {
                        revision: row.revision(),
                        manifest: manifest.clone(),
                    })
                }))
            },
        )
    }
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
    if tenant != &key.app.zone.tenant {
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
