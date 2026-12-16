//! Local operator-only, read-only catalogue migration audit. Not a
//! discovery endpoint, authorization decision, write plan, or cutover.
use super::{decode_row, open_private_table, read_error, Error, COLUMNS, TABLE};
use horizon_core::catalogue::{AppKey, Name, ServiceKey, ZoneKey};
use libssdb::client::{
    decode_count, Compare, Filter, Operation, Outcome, ProjectedPage, ProjectedRow, Scalar,
    ScalarRef, Session,
};
use std::{collections::BTreeSet, num::NonZeroU64, path::Path, sync::Arc};

const PAGE_ROWS: u8 = 8;
const MAX_ROWS: u16 = 128;
pub const AUDIT_REQUESTS: usize = (MAX_ROWS as usize / PAGE_ROWS as usize) + 3;

/// Aggregate counts only, without exposing any private record keys.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditCounts {
    pub active: u16,
    pub tombstones: u16,
    pub publication_receipts: u16,
    pub revision_fences: u16,
    pub revision_receipts: u16,
}

impl AuditCounts {
    fn observe(&mut self, kind: RowKind) {
        match kind {
            RowKind::Active => self.active += 1,
            RowKind::Tombstone => self.tombstones += 1,
            RowKind::PublicationReceipt => self.publication_receipts += 1,
            RowKind::RevisionFence => self.revision_fences += 1,
            RowKind::RevisionReceipt => self.revision_receipts += 1,
        }
    }

    fn inactive(self) -> u16 {
        self.tombstones + self.publication_receipts + self.revision_fences + self.revision_receipts
    }
}

/// An explicitly provisioned, local, operator-only reader for the six-column
/// private catalogue. Do not pass an endpoint from an application request.
pub struct LegacyCatalogueAudit {
    tenant: Name,
    session: Session,
}

impl LegacyCatalogueAudit {
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            tenant,
            session: open_private_table(endpoint, TABLE, COLUMNS.len())?,
        })
    }

    /// Query official SSDB using one pair of full native row counts and
    /// validated projection pages at the same generation. Scope and resource
    /// denial abort this audit without returning partial counts.
    pub fn verify(&self, ids: &[[u8; 16]; AUDIT_REQUESTS]) -> Result<(u64, AuditCounts), Error> {
        check_coverage(
            &self.tenant,
            ids,
            |id, active| count_native(&self.session, id, active),
            |id, after| {
                self.session
                    .projection_page(id, &COLUMNS, after, PAGE_ROWS)
                    .map_err(read_error)
            },
        )
    }
}

fn count_native(
    session: &Session,
    request_id: [u8; 16],
    active: bool,
) -> Result<(u64, u16), Error> {
    let Outcome::Data { version, bytes } = session
        .submit(
            request_id,
            &Operation::Count {
                filter: Filter {
                    column: 5,
                    compare: Compare::Equal,
                    value: ScalarRef::Boolean(active),
                },
                limit: MAX_ROWS + 1,
            },
        )
        .map_err(read_error)?
    else {
        return Err(Error::UnexpectedReply);
    };
    Ok((version, decode_count(&bytes).map_err(read_error)?))
}

/// Verified snapshot mechanics, independent of the operator's source
/// descriptor. A page alone cannot establish that a row-restricted
/// enrollment saw every row. Cross-check native counts at the same generation.
fn capture(
    tenant: &Name,
    ids: &[[u8; 16]; AUDIT_REQUESTS],
    mut count: impl FnMut([u8; 16], bool) -> Result<(u64, u16), Error>,
    mut page: impl FnMut([u8; 16], Option<u64>) -> Result<ProjectedPage, Error>,
) -> Result<Captured, Error> {
    if ids.contains(&[0; 16]) || ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(Error::Rejected);
    }
    let (generation, active) = count(ids[0], true)?;
    let (inactive_generation, inactive) = count(ids[1], false)?;
    let total = active.checked_add(inactive).ok_or(Error::Rejected)?;
    if generation == 0 || generation != inactive_generation || total > MAX_ROWS {
        return Err(Error::Rejected);
    }
    let mut cursor = None;
    let mut rows = Vec::with_capacity(usize::from(total));
    let mut keys = BTreeSet::new();
    let mut counts = AuditCounts::default();
    for id in &ids[2..] {
        let result = page(*id, cursor)?;
        let length = result.rows.len();
        if result.generation != generation || length > usize::from(PAGE_ROWS) {
            return Err(Error::Rejected);
        }
        let mut last = cursor;
        for row in result.rows {
            if row.row <= last.unwrap_or(0) || rows.len() == usize::from(total) {
                return Err(Error::UnexpectedReply);
            }
            let kind = classify_row(tenant, &row)?;
            let Some(Scalar::Text(key)) = row.values.first() else {
                return Err(Error::Schema);
            };
            if !keys.insert(key.clone()) {
                return Err(Error::UnexpectedReply);
            }
            counts.observe(kind);
            last = Some(row.row);
            rows.push(row);
        }
        let expected = if length == usize::from(PAGE_ROWS) {
            last
        } else {
            None
        };
        if expected != result.next_after {
            return Err(Error::UnexpectedReply);
        }
        if expected.is_none() {
            if rows.len() != usize::from(total)
                || counts.active != active
                || counts.inactive() != inactive
            {
                return Err(Error::Rejected);
            }
            return Ok(Captured {
                generation,
                rows,
                counts,
            });
        }
        cursor = expected;
    }
    Err(Error::Rejected)
}

struct Captured {
    generation: u64,
    rows: Vec<ProjectedRow>,
    counts: AuditCounts,
}

/// Validated legacy row families. Audit output never discloses names,
/// raw records, operation bytes, nonces, or receipt digests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RowKind {
    Active,
    Tombstone,
    PublicationReceipt,
    RevisionFence,
    RevisionReceipt,
}

/// Evaluate the integrity and coverage of page evidence before it can be
/// used in a migration audit. The trusted local caller must supply data from
/// official SSDB; this function alone does not attest a live server.
pub fn check_coverage(
    tenant: &Name,
    ids: &[[u8; 16]; AUDIT_REQUESTS],
    count: impl FnMut([u8; 16], bool) -> Result<(u64, u16), Error>,
    page: impl FnMut([u8; 16], Option<u64>) -> Result<ProjectedPage, Error>,
) -> Result<(u64, AuditCounts), Error> {
    let result = capture(tenant, ids, count, page)?;
    debug_assert_eq!(
        result.rows.len(),
        usize::from(result.counts.active + result.counts.inactive())
    );
    Ok((result.generation, result.counts))
}

/// Derive the required membership field from one exact canonical persisted
/// row. Accepting an unknown key family would silently lose migration data.
pub fn classify_row(tenant: &Name, row: &ProjectedRow) -> Result<RowKind, Error> {
    classify(tenant, row).map(|(kind, _)| kind)
}

fn classify(tenant: &Name, row: &ProjectedRow) -> Result<(RowKind, String), Error> {
    let id = NonZeroU64::new(row.row).ok_or(Error::UnexpectedReply)?;
    if row.version == 0 {
        return Err(Error::UnexpectedReply);
    }
    let Some(Scalar::Text(key)) = row.values.first() else {
        return Err(Error::Schema);
    };
    if key.len() > 700 {
        return Err(Error::Schema);
    }
    let parse = |value| Name::parse(value).map_err(|_| Error::Schema);
    let coords = |t, z, a, d| -> Result<AppKey, Error> {
        let app = AppKey {
            zone: ZoneKey {
                tenant: parse(t)?,
                zone: parse(z)?,
            },
            app: parse(a)?,
            deployment: parse(d)?,
        };
        if &app.zone.tenant != tenant {
            return Err(Error::Scope);
        }
        Ok(app)
    };
    let parts: Vec<_> = key.split('|').collect();
    match parts.as_slice() {
        [t, z, a, d, s] => {
            let key_parts = ServiceKey {
                app: coords(t, z, a, d)?,
                service: parse(s)?,
            };
            let base = row.values.get(..6).ok_or(Error::Schema)?;
            let data = decode_row(Arc::new(()), &key_parts, key, id, row.version, base)?;
            if data.active() {
                Ok((
                    RowKind::Active,
                    super::membership_key(tenant, &key_parts.app)?,
                ))
            } else {
                Ok((RowKind::Tombstone, "-".into()))
            }
        }
        ["", family @ ("publication" | "batch-revision"), t, z, a, d, rest @ ..] => {
            coords(t, z, a, d)?;
            let [_, Scalar::Integer(revision), Scalar::Integer(0), Scalar::Bytes(digest), Scalar::Integer(0), Scalar::Boolean(false)] =
                row.values.get(..6).ok_or(Error::Schema)?
            else {
                return Err(Error::Schema);
            };
            if *revision < 1 || digest.len() != 32 || digest.iter().all(|b| *b == 0) {
                return Err(Error::Schema);
            }
            let kind = match (*family, rest) {
                ("publication", [nonce])
                    if nonce.len() == 32
                        && nonce
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        && nonce.bytes().any(|b| b != b'0') =>
                {
                    RowKind::PublicationReceipt
                }
                ("batch-revision", []) => RowKind::RevisionFence,
                ("batch-revision", [suffix]) if *suffix == revision.to_string() => {
                    RowKind::RevisionReceipt
                }
                _ => return Err(Error::Schema),
            };
            Ok((kind, "-".into()))
        }
        _ => Err(Error::Schema),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(active: bool) -> ProjectedRow {
        ProjectedRow {
            row: 1,
            version: 2,
            values: vec![
                Scalar::Text("a|eu|shop|one|items".into()),
                Scalar::Integer(1),
                Scalar::Integer(2),
                Scalar::Bytes(b"\x0aGET /items".to_vec()),
                Scalar::Integer(64),
                Scalar::Boolean(active),
            ],
        }
    }

    fn metadata(key: &str) -> ProjectedRow {
        let mut row = service(false);
        row.values[0] = Scalar::Text(key.into());
        row.values[2] = Scalar::Integer(0);
        row.values[3] = Scalar::Bytes(vec![1; 32]);
        row.values[4] = Scalar::Integer(0);
        row
    }

    fn tenant() -> Name {
        Name::parse("a").unwrap()
    }

    #[test]
    fn classifies_all_native_row_families_without_promoting_tombstones() {
        let t = tenant();
        assert_eq!(
            classify(&t, &service(true)).unwrap(),
            (RowKind::Active, "a|eu|shop|one|".into())
        );
        assert_eq!(
            classify(&t, &service(false)).unwrap(),
            (RowKind::Tombstone, "-".into())
        );
        for (key, kind) in [
            (
                "|publication|a|eu|shop|one|00000000000000000000000000000003",
                RowKind::PublicationReceipt,
            ),
            ("|batch-revision|a|eu|shop|one", RowKind::RevisionFence),
            ("|batch-revision|a|eu|shop|one|1", RowKind::RevisionReceipt),
        ] {
            assert_eq!(classify_row(&t, &metadata(key)), Ok(kind));
        }
    }

    fn ids() -> [[u8; 16]; AUDIT_REQUESTS] {
        std::array::from_fn(|i| [u8::try_from(i + 1).unwrap(); 16])
    }

    #[test]
    fn coverage_rejects_generation_drift_incomplete_pages_and_reused_ids() {
        let t = tenant();
        let count = |_, active| Ok((9, if active { 1 } else { 0 }));
        let complete = |_, _| {
            Ok(ProjectedPage {
                generation: 9,
                next_after: None,
                rows: vec![service(true)],
            })
        };
        let (generation, counts) = check_coverage(&t, &ids(), count, complete).unwrap();
        assert_eq!(generation, 9);
        assert_eq!(counts.active, 1);
        for (generation, rows, next_after) in [
            (10, vec![service(true)], None),
            (9, vec![], None),
            (9, vec![service(true)], Some(1)),
            (9, vec![service(false)], None),
        ] {
            assert!(check_coverage(&t, &ids(), count, |_, _| Ok(ProjectedPage {
                generation,
                rows: rows.clone(),
                next_after,
            }))
            .is_err());
        }
        assert!(check_coverage(
            &t,
            &[[1; 16]; AUDIT_REQUESTS],
            |_, _| panic!("no query"),
            complete
        )
        .is_err());
    }

    #[test]
    fn rejects_foreign_and_unknown_rows_and_noncanonical_receipts() {
        let t = tenant();
        for key in [
            "|publication|b|eu|shop|one|00000000000000000000000000000003",
            "|publication|a|eu|shop|one|00000000000000000000000000000000",
            "|publication|a|eu|shop|one|0000000000000000000000000000000A",
            "|batch-revision|a|eu|shop|one|2",
            "|batch-revision|a|eu|shop|one|01",
            "|unrecognized|a|eu|shop|one",
        ] {
            assert!(classify_row(&t, &metadata(key)).is_err(), "{key}");
        }
    }
}
