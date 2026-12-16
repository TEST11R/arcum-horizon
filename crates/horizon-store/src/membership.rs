//! A single exact native Match, projecting names only. No app prefix scans,
//! in-memory side index, or parallel table competing for authority.
use super::{membership_key, read_error, Error, Store};
use horizon_core::catalogue::{AppKey, Name};
use libssdb::client::{Compare, Filter, MatchRow, Scalar, ScalarRef};
use std::collections::BTreeSet;

const PROJECTION: [u8; 3] = [0, 5, 6];
const DISCRIMINATOR: u8 = 6;
pub const MAX_MEMBERS: u16 = 32;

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
