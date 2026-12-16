//! Local operator-only, read-only catalogue migration audit. Not a
//! discovery endpoint, authorization decision, write plan, or cutover.
use super::{decode_row, Error};
use horizon_core::catalogue::{AppKey, Name, ServiceKey, ZoneKey};
use libssdb::client::{ProjectedRow, Scalar};
use std::{num::NonZeroU64, sync::Arc};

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
