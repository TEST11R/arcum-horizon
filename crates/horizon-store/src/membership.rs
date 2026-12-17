//! A single exact native Match, projecting names or full manifests. No app prefix scans,
//! in-memory side index, or parallel table competing for authority.
use super::{
    decode_row, ensure_origin, membership_key, read_error, request_id, Error, Store, Stored,
};
use horizon_core::{
    advisory::CurrentService,
    catalogue::{AppKey, Name, ServiceKey},
};
use libssdb::client::{Compare, Filter, MatchRow, Scalar, ScalarRef};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Arc,
};

const PROJECTION: [u8; 3] = [0, 5, 6];
const MANIFEST_PROJECTION: [u8; 7] = [0, 1, 2, 3, 4, 5, 6];
const DISCRIMINATOR: u8 = 6;
pub const MAX_MEMBERS: u16 = 32;

/// One fresh app observation, including the exact native session even for
/// an empty result. This is not an app inventory or cross-app transaction.
pub struct AppCatalogue {
    origin: Arc<()>,
    request_id: [u8; 16],
    app: AppKey,
    records: Vec<Stored>,
}

impl AppCatalogue {
    pub fn app(&self) -> &AppKey {
        &self.app
    }

    pub fn services(&self) -> impl Iterator<Item = CurrentService<'_>> {
        self.records.iter().filter_map(Stored::current_service)
    }
}

impl Store {
    /// Return names visible to the bound private SSDB enrollment at one
    /// Match. An operator must provision full row visibility for this app
    /// for that result to represent complete membership. No fallback exists
    /// for the legacy schema, overflow, or a rejected native request.
    pub fn read_membership(&self, id: [u8; 16], app: &AppKey) -> Result<Vec<Name>, Error> {
        let scope = membership_key(&self.tenant, app)?;
        if !self.membership_layout {
            return Err(Error::Schema);
        }
        if id == [0; 16] {
            return Err(Error::Rejected);
        }
        let rows = self
            .session
            .select(
                id,
                &PROJECTION,
                Filter {
                    column: DISCRIMINATOR,
                    compare: Compare::Equal,
                    value: ScalarRef::Text(&scope),
                },
                MAX_MEMBERS + 1,
            )
            .map_err(read_error)?;
        decode_members(&scope, &rows)
    }
    /// One exact Match for full active manifests. The result is scoped to
    /// one app and the operator's enrolled visibility, never a zone scan.
    pub fn read_membership_manifests_while(
        &self,
        id: [u8; 16],
        app: &AppKey,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Vec<Stored>, Error> {
        let scope = membership_key(&self.tenant, app)?;
        if !self.membership_layout {
            return Err(Error::Schema);
        }
        request_id(id)?;
        observe_manifests(self.origin.clone(), app, &scope, allowed, || {
            self.session
                .select(
                    id,
                    &MANIFEST_PROJECTION,
                    Filter {
                        column: DISCRIMINATOR,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&scope),
                    },
                    MAX_MEMBERS + 1,
                )
                .map_err(read_error)
        })
    }
    pub fn membership_scope_matches(&self, tenant: &Name) -> bool {
        self.membership_layout && &self.tenant == tenant
    }

    pub fn observe_app_catalogue_while(
        &self,
        id: [u8; 16],
        app: &AppKey,
        allowed: &dyn Fn() -> bool,
    ) -> Result<AppCatalogue, Error> {
        let records = self.read_membership_manifests_while(id, app, allowed)?;
        Ok(AppCatalogue {
            origin: self.origin.clone(),
            request_id: id,
            app: app.clone(),
            records,
        })
    }

    /// Read the exact same app afresh, without replaying the old request.
    /// Row identity, version and all manifest fields must still agree.
    pub fn confirm_app_catalogue_while(
        &self,
        id: [u8; 16],
        expected: &AppCatalogue,
        allowed: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        validate_confirmation(&self.origin, id, expected)?;
        let current = self.read_membership_manifests_while(id, expected.app(), allowed)?;
        confirm_records(expected, &current)
    }
}

fn validate_confirmation(
    origin: &Arc<()>,
    id: [u8; 16],
    expected: &AppCatalogue,
) -> Result<(), Error> {
    ensure_origin(origin, &expected.origin)?;
    request_id(id)?;
    if id == expected.request_id {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn confirm_records(expected: &AppCatalogue, current: &[Stored]) -> Result<(), Error> {
    if expected.records == current {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

fn observe_manifests(
    origin: Arc<()>,
    app: &AppKey,
    scope: &str,
    allowed: &dyn Fn() -> bool,
    select: impl FnOnce() -> Result<Vec<MatchRow>, Error>,
) -> Result<Vec<Stored>, Error> {
    let check = || {
        if allowed() {
            Ok(())
        } else {
            Err(Error::Rejected)
        }
    };
    check()?;
    let rows = select();
    check()?;
    let decoded = rows.and_then(|rows| decode_manifests(origin, app, scope, &rows));
    check()?;
    decoded
}

fn decode_manifests(
    origin: Arc<()>,
    app: &AppKey,
    scope: &str,
    rows: &[MatchRow],
) -> Result<Vec<Stored>, Error> {
    if rows.len() > usize::from(MAX_MEMBERS) {
        return Err(Error::Rejected);
    }
    let mut manifests = BTreeMap::new();
    let mut row_ids = BTreeSet::new();
    for entry in rows {
        let row = NonZeroU64::new(entry.row).ok_or(Error::UnexpectedReply)?;
        if !row_ids.insert(row) {
            return Err(Error::UnexpectedReply);
        }
        let Some((Scalar::Text(discriminator), fields)) = entry.values.split_last() else {
            return Err(Error::Schema);
        };
        if discriminator != scope {
            return Err(Error::Scope);
        }
        let Some(Scalar::Text(exact)) = fields.first() else {
            return Err(Error::Schema);
        };
        let name = Name::parse(exact.strip_prefix(scope).ok_or(Error::Scope)?)
            .map_err(|_| Error::UnexpectedReply)?;
        let key = ServiceKey {
            app: app.clone(),
            service: name.clone(),
        };
        let record = decode_row(origin.clone(), &key, exact, row, entry.version, fields)?;
        if !record.active() || manifests.insert(name, record).is_some() {
            return Err(Error::UnexpectedReply);
        }
    }
    Ok(manifests.into_values().collect())
}

fn decode_members(scope: &str, rows: &[MatchRow]) -> Result<Vec<Name>, Error> {
    // Even a transport that returns only its requested limit cannot make
    // an overflowing deployment look like a complete shorter result.
    if rows.len() > usize::from(MAX_MEMBERS) {
        return Err(Error::Rejected);
    }
    let mut names = BTreeSet::new();
    let mut row_ids = BTreeSet::new();
    for row in rows {
        if row.row == 0 || row.version == 0 || !row_ids.insert(row.row) {
            return Err(Error::UnexpectedReply);
        }
        let [Scalar::Text(key), Scalar::Boolean(true), Scalar::Text(discriminator)] =
            row.values.as_slice()
        else {
            return Err(Error::UnexpectedReply);
        };
        if discriminator != scope {
            return Err(Error::Scope);
        }
        let suffix = key.strip_prefix(scope).ok_or(Error::Scope)?;
        let name = Name::parse(suffix).map_err(|_| Error::UnexpectedReply)?;
        if !names.insert(name) {
            return Err(Error::UnexpectedReply);
        }
    }
    Ok(names.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = "a|eu|shop|live|";

    fn row(id: u64, key: &str, active: bool, discriminator: &str) -> MatchRow {
        MatchRow {
            row: id,
            version: 1,
            values: vec![
                Scalar::Text(key.into()),
                Scalar::Boolean(active),
                Scalar::Text(discriminator.into()),
            ],
        }
    }

    fn app() -> AppKey {
        use horizon_core::catalogue::ZoneKey;
        let name = |v| Name::parse(v).unwrap();
        AppKey {
            zone: ZoneKey {
                tenant: name("a"),
                zone: name("eu"),
            },
            app: name("shop"),
            deployment: name("live"),
        }
    }

    fn manifest_row(id: u64, key: &str) -> MatchRow {
        use super::super::{encode_operations, Manifest};
        use horizon_core::{advisory::OperationName, catalogue::Protocol};
        let manifest = Manifest {
            protocol: Protocol::Http,
            max_payload_bytes: 512,
            operations: [OperationName::parse("GET /items").unwrap()]
                .into_iter()
                .collect(),
        };
        MatchRow {
            row: id,
            version: 3,
            values: vec![
                Scalar::Text(key.into()),
                Scalar::Integer(4),
                Scalar::Integer(2),
                Scalar::Bytes(encode_operations(&manifest).unwrap()),
                Scalar::Integer(512),
                Scalar::Boolean(true),
                Scalar::Text(SCOPE.into()),
            ],
        }
    }

    #[test]
    fn both_empty_and_populated_catalogues_require_the_same_session_and_fresh_id() {
        let origin = Arc::new(());
        let row = manifest_row(1, "a|eu|shop|live|alpha");
        let to_records =
            |rows: &[MatchRow]| decode_manifests(origin.clone(), &app(), SCOPE, rows).unwrap();
        let expected = AppCatalogue {
            origin: origin.clone(),
            request_id: [1; 16],
            app: app(),
            records: to_records(std::slice::from_ref(&row)),
        };
        assert_eq!(validate_confirmation(&origin, [2; 16], &expected), Ok(()));
        assert_eq!(
            validate_confirmation(&origin, [1; 16], &expected),
            Err(Error::Rejected)
        );
        assert_eq!(
            confirm_records(&expected, &to_records(std::slice::from_ref(&row))),
            Ok(())
        );
        assert_eq!(confirm_records(&expected, &[]), Err(Error::Rejected));
        let mut rotated_row = row.clone();
        rotated_row.version += 1;
        assert_eq!(
            confirm_records(&expected, &to_records(&[rotated_row])),
            Err(Error::Rejected)
        );
        let mut changed_quota = row;
        changed_quota.values[4] = Scalar::Integer(1024);
        assert_eq!(
            confirm_records(&expected, &to_records(&[changed_quota])),
            Err(Error::Rejected)
        );
        let empty = AppCatalogue {
            records: vec![],
            ..expected
        };
        assert_eq!(confirm_records(&empty, &[]), Ok(()));
        assert_eq!(
            validate_confirmation(&Arc::new(()), [2; 16], &empty),
            Err(Error::Scope)
        );
    }

    #[test]
    fn one_match_keeps_full_manifests_and_refuses_partial_or_foreign_rows() {
        let app = app();
        let alpha = manifest_row(1, "a|eu|shop|live|alpha");
        let beta = manifest_row(2, "a|eu|shop|live|beta");
        let decode = |rows: &[MatchRow]| decode_manifests(Arc::new(()), &app, SCOPE, rows);
        let found = decode(&[beta, alpha.clone()]).unwrap();
        let service = found[0].current_service().unwrap();
        assert_eq!(service.key.service.as_str(), "alpha");
        assert_eq!(service.revision, 4);
        assert_eq!(service.max_payload_bytes, 512);
        assert_eq!(
            service.operations.iter().next().unwrap().as_str(),
            "GET /items"
        );
        assert!(decode(&[alpha.clone(), alpha.clone()]).is_err());
        let mut invalid = alpha.clone();
        invalid.version = 0;
        assert!(decode(&[invalid]).is_err());
        let mut inactive = alpha;
        inactive.values[5] = Scalar::Boolean(false);
        assert!(decode(&[inactive]).is_err());
        assert_eq!(
            decode(&[manifest_row(1, "a|eu|shop|other|alpha")]),
            Err(Error::Scope)
        );
        let overflow = (1..=u64::from(MAX_MEMBERS) + 1)
            .map(|id| manifest_row(id, &format!("{SCOPE}s{id}")))
            .collect::<Vec<_>>();
        assert_eq!(decode(&overflow), Err(Error::Rejected));
    }

    #[test]
    fn a_revoked_match_reveals_neither_catalogue_nor_error() {
        let allowed = std::cell::Cell::new(true);
        for reply in [Ok(Vec::new()), Err(Error::Unavailable)] {
            allowed.set(true);
            assert_eq!(
                observe_manifests(Arc::new(()), &app(), SCOPE, &|| allowed.get(), || {
                    allowed.set(false);
                    reply
                }),
                Err(Error::Rejected)
            );
        }
    }

    #[test]
    fn exact_members_sort_and_different_apps_and_inactive_rows_fail_closed() {
        let a = row(1, "a|eu|shop|live|alpha", true, SCOPE);
        let b = row(2, "a|eu|shop|live|beta", true, SCOPE);
        assert_eq!(
            decode_members(SCOPE, &[b, a.clone()]).unwrap(),
            [Name::parse("alpha").unwrap(), Name::parse("beta").unwrap()]
        );
        for invalid in [
            row(2, "b|eu|shop|live|beta", true, SCOPE),
            row(2, "a|eu|shop|live|beta", false, SCOPE),
            row(2, "a|eu|shop|live|beta", true, "-"),
            row(2, "a|eu|shop|link|beta", true, SCOPE),
            row(2, "a|eu|shop|live|beta|nested", true, SCOPE),
            row(1, "a|eu|shop|live|beta", true, SCOPE),
            row(2, "a|eu|shop|live|alpha", true, SCOPE),
        ] {
            assert!(decode_members(SCOPE, &[a.clone(), invalid]).is_err());
        }
    }

    #[test]
    fn empty_is_distinct_from_limit_overflow() {
        assert_eq!(decode_members(SCOPE, &[]).unwrap(), Vec::<Name>::new());
        let rows: Vec<_> = (1..=u64::from(MAX_MEMBERS) + 1)
            .map(|id| row(id, &format!("{SCOPE}svc{id}"), true, SCOPE))
            .collect();
        assert_eq!(
            decode_members(SCOPE, &rows[..usize::from(MAX_MEMBERS)])
                .unwrap()
                .len(),
            usize::from(MAX_MEMBERS)
        );
        assert_eq!(decode_members(SCOPE, &rows), Err(Error::Rejected));
    }
}
