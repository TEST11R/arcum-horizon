//! Status projection for an authenticated Rust panel. This is neither a
//! discovery endpoint nor a publication, lease, or routing authority.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use crate::{Error, Store, Stored};
use horizon_core::catalogue::{Name, NamedServices};

#[derive(Debug, Eq, PartialEq)]
pub enum ServiceStatus {
    Current { revision: u64 },
    NotAvailable,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PanelService {
    pub requested_name: Name,
    pub status: ServiceStatus,
}

impl Store {
    /// Read exact, already authorized names using the existing private SSDB
    /// binding. Do not give this method a cached role or a caller-controlled
    /// endpoint. On any denial or store failure, withhold the entire panel
    /// response. Returned rows are not one transactional snapshot.
    pub fn read_panel_services_while(
        &self,
        selection: &NamedServices<'_>,
        ids: &[[[u8; 16]; 2]],
        allowed: &dyn Fn() -> bool,
    ) -> Result<Vec<PanelService>, Error> {
        panel_services_while(selection, allowed, || {
            self.read_named_while(selection, ids, allowed)
        })
    }
}

fn panel_services_while(
    selection: &NamedServices<'_>,
    allowed: &dyn Fn() -> bool,
    read: impl FnOnce() -> Result<Vec<Option<Stored>>, Error>,
) -> Result<Vec<PanelService>, Error> {
    if !allowed() {
        return Err(Error::Rejected);
    }
    let rows = read()?;
    if !allowed() {
        return Err(Error::Rejected);
    }
    if rows.len() != selection.keys().len() {
        return Err(Error::UnexpectedReply);
    }
    let mut view = Vec::with_capacity(rows.len());
    for (key, row) in selection.keys().iter().zip(rows) {
        let status = match row {
            Some(row) if &row.key != *key => return Err(Error::Scope),
            Some(row) if row.active() => {
                let revision = u64::try_from(row.revision()).map_err(|_| Error::Schema)?;
                if revision == 0 {
                    return Err(Error::Schema);
                }
                ServiceStatus::Current { revision }
            }
            // A legacy or withdrawn listing grants nothing and is not
            // distinguishable from a missing service through this view.
            _ => ServiceStatus::NotAvailable,
        };
        view.push(PanelService {
            requested_name: key.service.clone(),
            status,
        });
    }
    if !allowed() {
        return Err(Error::Rejected);
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manifest;
    use horizon_core::catalogue::{AppKey, Protocol, ServiceKey, ZoneKey};
    use std::{cell::Cell, collections::BTreeSet, num::NonZeroU64, sync::Arc};

    fn key(service: &str) -> ServiceKey {
        let n = |s| Name::parse(s).unwrap();
        ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("local"),
                },
                app: n("admin"),
                deployment: n("lab"),
            },
            service: n(service),
        }
    }

    fn stored(key: &ServiceKey, revision: i64, active: bool) -> Stored {
        Stored {
            origin: Arc::new(()),
            key: key.clone(),
            row: NonZeroU64::new(8).unwrap(),
            row_version: NonZeroU64::new(9).unwrap(),
            revision,
            active,
            manifest: Manifest {
                protocol: Protocol::Http,
                operations: BTreeSet::new(),
                max_payload_bytes: 1024,
            },
        }
    }

    #[test]
    fn preserves_request_order_and_hides_tombstone_metadata() {
        let (a, b, c) = (key("a"), key("b"), key("c"));
        let sel = NamedServices::new(&[&b, &a, &c]).unwrap();
        let got = panel_services_while(&sel, &|| true, || {
            Ok(vec![
                Some(stored(&b, 7, false)),
                Some(stored(&a, 2, true)),
                None,
            ])
        })
        .unwrap();
        assert_eq!(
            got,
            vec![
                PanelService {
                    requested_name: b.service,
                    status: ServiceStatus::NotAvailable
                },
                PanelService {
                    requested_name: a.service,
                    status: ServiceStatus::Current { revision: 2 }
                },
                PanelService {
                    requested_name: c.service,
                    status: ServiceStatus::NotAvailable
                },
            ]
        );
    }

    #[test]
    fn denial_does_not_read() {
        let a = key("a");
        let sel = NamedServices::new(&[&a]).unwrap();
        assert_eq!(
            panel_services_while(&sel, &|| false, || panic!("denied request read the store")),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn revocation_after_read_withholds_everything() {
        let a = key("a");
        let sel = NamedServices::new(&[&a]).unwrap();
        let access = Cell::new(true);
        let result = panel_services_while(&sel, &|| access.get(), || {
            access.set(false);
            Ok(vec![Some(stored(&a, 2, true))])
        });
        assert_eq!(result, Err(Error::Rejected));
    }

    #[test]
    fn rejects_short_or_substituted_store_results() {
        let (a, b) = (key("a"), key("b"));
        let sel = NamedServices::new(&[&a]).unwrap();
        assert_eq!(
            panel_services_while(&sel, &|| true, || Ok(vec![])),
            Err(Error::UnexpectedReply)
        );
        assert_eq!(
            panel_services_while(&sel, &|| true, || Ok(vec![Some(stored(&b, 2, true))])),
            Err(Error::Scope)
        );
    }

    #[test]
    fn store_failure_never_looks_like_an_empty_catalogue() {
        let a = key("a");
        let sel = NamedServices::new(&[&a]).unwrap();
        assert_eq!(
            panel_services_while(&sel, &|| true, || Err(Error::Unavailable)),
            Err(Error::Unavailable)
        );
    }
}
