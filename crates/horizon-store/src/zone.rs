//! Central-owned registry metadata; not an authentication or routing layer.
//! One operator-managed private table arbitrates global Zero and Mini IDs.
use super::{ensure_origin, mutation, open_private_table, read_error, read_ids, request_id, Error};
use horizon_core::catalogue::{Name, Zone, ZoneKey};
use libssdb::client::{decode_scalars, Operation, Outcome, Scalar, ScalarRef, Session};
use std::{num::NonZeroU64, path::Path, sync::Arc};

pub const TABLE: &str = "horizon-zones";
pub const SCHEMA: [&str; 5] = ["!text", "!text", "!text", "integer", "boolean"];
const COLUMNS: [u8; 5] = [0, 1, 2, 3, 4];

pub struct Registry {
    tenant: Name,
    session: Session,
    origin: Arc<()>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Placement {
    zone: Zone,
    row: NonZeroU64,
    row_version: NonZeroU64,
    revision: i64,
    active: bool,
    origin: Arc<()>,
}

impl Placement {
    pub fn active_zone(&self) -> Option<&Zone> {
        self.active.then_some(&self.zone)
    }

    pub fn revision(&self) -> i64 {
        self.revision
    }
}

impl Registry {
    /// All Central operator instances use the same registry enrollment. The
    /// tenant must come from trusted Central context, never the caller's path.
    /// Do not distribute the global registry enrollment to tenants or workers.
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        let session = open_private_table(endpoint, TABLE, SCHEMA.len())?;
        Ok(Self {
            tenant,
            session,
            origin: Arc::new(()),
        })
    }

    /// One insert reserves all three indexed identities in a single native
    /// row: exact tenant/zone, physical Zero, and zonal Mini. Not an upsert.
    pub fn register(&self, id: [u8; 16], row: NonZeroU64, zone: &Zone) -> Result<u64, Error> {
        request_id(id)?;
        let key = scoped(&self.tenant, &zone.key)?;
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &values(&key, zone, 1, true),
            },
        ))
    }

    pub fn read(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        zone: &ZoneKey,
    ) -> Result<Option<Placement>, Error> {
        self.read_while(locate_id, read_id, zone, &|| true)
    }

    /// Check the caller's live authorization before and after each native read.
    pub fn read_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        zone: &ZoneKey,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Placement>, Error> {
        read_ids(locate_id, read_id)?;
        let key = scoped(&self.tenant, zone)?;
        let observed = guarded_lookup(
            allowed,
            || {
                self.session
                    .locate(locate_id, 0, ScalarRef::Text(&key))
                    .map_err(read_error)
            },
            |row| {
                let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
                let Outcome::Data { version, bytes } = self
                    .session
                    .read(read_id, row.get(), &COLUMNS)
                    .map_err(read_error)?
                else {
                    return Err(Error::UnexpectedReply);
                };
                Ok((row, version, bytes))
            },
        )?;
        observed
            .map(|(row, version, bytes)| {
                decode(
                    self.origin.clone(),
                    zone,
                    &key,
                    row,
                    version,
                    &decode_scalars(&bytes).map_err(|_| Error::Schema)?,
                )
            })
            .transpose()
    }

    /// Terminal tombstone keeps all identities reserved. It cannot be used to
    /// enroll a replacement runtime. Unknown writes are reconciled by reading.
    pub fn retire(&self, id: [u8; 16], placement: &Placement) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &placement.origin)?;
        let key = scoped(&self.tenant, &placement.zone.key)?;
        if !placement.active {
            return Err(Error::Withdrawn);
        }
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: placement.row.get(),
                version: placement.row_version.get(),
                values: &values(&key, &placement.zone, 2, false),
            },
        ))
    }
}

// Each call observes authorization immediately before and after native I/O.
// The closure boundary also permits testing expiry without a network listener.
fn guarded_lookup<T>(
    allowed: &dyn Fn() -> bool,
    locate: impl FnOnce() -> Result<Option<u64>, Error>,
    read: impl FnOnce(u64) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    if !allowed() {
        return Err(Error::Rejected);
    }
    let row = locate()?;
    if !allowed() {
        return Err(Error::Rejected);
    }
    let Some(row) = row else { return Ok(None) };
    let value = read(row)?;
    if !allowed() {
        return Err(Error::Rejected);
    }
    Ok(Some(value))
}

fn scoped(tenant: &Name, key: &ZoneKey) -> Result<String, Error> {
    if tenant != &key.tenant {
        return Err(Error::Scope);
    }
    Ok(format!("{}|{}", tenant.as_str(), key.zone.as_str()))
}

fn values<'a>(key: &'a str, zone: &'a Zone, revision: i64, active: bool) -> [ScalarRef<'a>; 5] {
    [
        ScalarRef::Text(key),
        ScalarRef::Text(zone.zero_id.as_str()),
        ScalarRef::Text(zone.mini_id.as_str()),
        ScalarRef::Integer(revision),
        ScalarRef::Boolean(active),
    ]
}

fn decode(
    origin: Arc<()>,
    lookup: &ZoneKey,
    exact: &str,
    row: NonZeroU64,
    version: u64,
    columns: &[Scalar],
) -> Result<Placement, Error> {
    let [Scalar::Text(key), Scalar::Text(zero), Scalar::Text(mini), Scalar::Integer(revision), Scalar::Boolean(active)] =
        columns
    else {
        return Err(Error::Schema);
    };
    if key != exact {
        return Err(Error::Scope);
    }
    if !matches!((*revision, *active), (1, true) | (2, false)) {
        return Err(Error::Schema);
    }
    Ok(Placement {
        zone: Zone {
            key: lookup.clone(),
            zero_id: Name::parse(zero).map_err(|_| Error::Schema)?,
            mini_id: Name::parse(mini).map_err(|_| Error::Schema)?,
        },
        row,
        row_version: NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?,
        revision: *revision,
        active: *active,
        origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn zone() -> Zone {
        Zone {
            key: ZoneKey {
                tenant: name("tenant-a"),
                zone: name("EU1"),
            },
            zero_id: name("zero-one"),
            mini_id: name("mini-one"),
        }
    }

    #[test]
    fn expiry_never_exposes_placement_or_starts_later_io() {
        use std::cell::Cell;
        for stop in 0..3 {
            let calls = Cell::new(0);
            let operations = Cell::new(0);
            let allowed = || {
                let n = calls.get();
                calls.set(n + 1);
                n < stop
            };
            let result = guarded_lookup(
                &allowed,
                || {
                    operations.set(operations.get() + 1);
                    Ok(Some(7))
                },
                |_| {
                    operations.set(operations.get() + 1);
                    Ok(99)
                },
            );
            assert_eq!(result, Err(Error::Rejected));
            assert_eq!(operations.get(), stop.min(2));
        }
        assert_eq!(guarded_lookup(&|| true, || Ok(Some(7)), Ok), Ok(Some(7)));
        assert_eq!(
            guarded_lookup(
                &|| true,
                || Ok(None),
                |_| -> Result<(), Error> { panic!("unexpected read") }
            ),
            Ok(None)
        );
        let checks = Cell::new(0);
        assert_eq!(
            guarded_lookup(
                &|| {
                    checks.set(checks.get() + 1);
                    checks.get() == 1
                },
                || Ok(None),
                |_| -> Result<(), Error> { panic!("unexpected read") }
            ),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn tenant_and_zone_key_cannot_alias_and_are_checked_before_binding() {
        let z = zone();
        assert_eq!(scoped(&name("tenant-a"), &z.key).unwrap(), "tenant-a|EU1");
        assert_eq!(scoped(&name("tenant-b"), &z.key), Err(Error::Scope));
        assert!(Name::parse("tenant-a|EU1").is_err());
    }

    #[test]
    fn retirement_preserves_all_indexed_identifiers() {
        let z = zone();
        let ids = [
            ScalarRef::Text("tenant-a|EU1"),
            ScalarRef::Text("zero-one"),
            ScalarRef::Text("mini-one"),
        ];
        let current = values("tenant-a|EU1", &z, 1, true);
        let retired = values("tenant-a|EU1", &z, 2, false);
        assert_eq!(&current[..3], &ids);
        assert_eq!(&retired[..3], &ids);
        assert_eq!(SCHEMA, ["!text", "!text", "!text", "integer", "boolean"]);
    }

    #[test]
    fn retired_placement_no_longer_yields_active_zone_even_on_exact_read() {
        let z = zone();
        let r = |rev, active| {
            [
                Scalar::Text("tenant-a|EU1".into()),
                Scalar::Text("zero-one".into()),
                Scalar::Text("mini-one".into()),
                Scalar::Integer(rev),
                Scalar::Boolean(active),
            ]
        };
        let get = |version, columns: &[Scalar]| {
            decode(
                Arc::new(()),
                &z.key,
                "tenant-a|EU1",
                NonZeroU64::MIN,
                version,
                columns,
            )
        };
        assert_eq!(get(7, &r(1, true)).unwrap().active_zone(), Some(&z));
        let old = get(8, &r(2, false)).unwrap();
        assert_eq!(old.revision(), 2);
        assert_eq!(old.active_zone(), None);
        assert_eq!(get(8, &r(2, true)), Err(Error::Schema));
        assert_eq!(get(0, &r(1, true)), Err(Error::UnexpectedReply));
        let mut corrupt = r(1, true);
        corrupt[0] = Scalar::Text("tenant-b|EU1".into());
        assert_eq!(get(7, &corrupt), Err(Error::Scope));
        corrupt[0] = Scalar::Text("tenant-a|EU1".into());
        corrupt[2] = Scalar::Text("mini|bad".into());
        assert_eq!(get(7, &corrupt), Err(Error::Schema));
    }
}
