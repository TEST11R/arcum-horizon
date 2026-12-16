//! Portable migration read evidence. Commitments include every logical row,
//! not the native CAS versions, and never expose contents or authorize writes.
use crate::migration_audit::{
    audit_binding, capture_native_while, classify, AuditBinding, BackfillPreview, Captured,
    LegacySnapshot, MigrationComparison, AUDIT_REQUESTS, CANDIDATE_COLUMNS,
};
use crate::{open_private_table, Error, TABLE};
use horizon_core::catalogue::Name;
use libssdb::client::{ProjectedRow, Scalar};
use sha2::{Digest, Sha256};
use std::path::Path;

const WIRE_DOMAIN: &[u8; 8] = b"HZMIGC01";
pub const AUDIT_COMMITMENT_LEN: usize = 90;
const BINDING_DOMAIN: &[u8; 8] = b"HZMIGB01";
const ROWS_DOMAIN: &[u8; 8] = b"HZMIGR01";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditCommitment {
    binding: [u8; 32],
    rows: [u8; 32],
    schema_revision: u64,
    generation: u64,
    row_count: u16,
}

impl AuditCommitment {
    pub fn binding_digest(&self) -> [u8; 32] {
        self.binding
    }
    pub fn logical_rows_digest(&self) -> [u8; 32] {
        self.rows
    }
    pub fn schema_revision(&self) -> u64 {
        self.schema_revision
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn row_count(&self) -> u16 {
        self.row_count
    }
}

impl AuditCommitment {
    /// Canonical fixed record; no tenant name, auth token, key, or raw rows.
    pub fn encode(&self) -> [u8; AUDIT_COMMITMENT_LEN] {
        let mut record = [0; AUDIT_COMMITMENT_LEN];
        record[..8].copy_from_slice(WIRE_DOMAIN);
        record[8..40].copy_from_slice(&self.binding);
        record[40..72].copy_from_slice(&self.rows);
        record[72..80].copy_from_slice(&self.schema_revision.to_be_bytes());
        record[80..88].copy_from_slice(&self.generation.to_be_bytes());
        record[88..90].copy_from_slice(&self.row_count.to_be_bytes());
        record
    }

    /// Decode data, not an authorization or signature check.
    pub fn decode(record: &[u8]) -> Result<Self, Error> {
        let record: &[u8; AUDIT_COMMITMENT_LEN] = record.try_into().map_err(|_| Error::Schema)?;
        if &record[..8] != WIRE_DOMAIN {
            return Err(Error::Schema);
        }
        let binding = record[8..40].try_into().unwrap();
        let rows = record[40..72].try_into().unwrap();
        let schema_revision = u64::from_be_bytes(record[72..80].try_into().unwrap());
        let generation = u64::from_be_bytes(record[80..88].try_into().unwrap());
        let row_count = u16::from_be_bytes(record[88..90].try_into().unwrap());
        if binding == [0; 32]
            || rows == [0; 32]
            || schema_revision == 0
            || generation < schema_revision
            || row_count > crate::migration_audit::MAX_ROWS
        {
            return Err(Error::Schema);
        }
        Ok(Self {
            binding,
            rows,
            schema_revision,
            generation,
            row_count,
        })
    }
}

impl AuditCommitment {
    /// Check a completed candidate after restart using only the saved logical
    /// commitment. This diagnostic never authorizes or performs backfill,
    /// installs a release, or enables membership on a migrated catalogue.
    /// The private descriptor is supplied only by the local operator.
    pub fn verify_candidate(
        &self,
        tenant: &Name,
        endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<MigrationComparison, Error> {
        self.verify_candidate_while(tenant, endpoint, ids, &|| true)
    }

    /// Recheck the local inhibitor before opening and before each native
    /// query, on capture completion and before returning the comparison.
    /// This never interrupts an operation already in flight and
    /// never returns a partial comparison.
    pub fn verify_candidate_while(
        &self,
        tenant: &Name,
        endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
        allowed: &dyn Fn() -> bool,
    ) -> Result<MigrationComparison, Error> {
        self.inspect_while(tenant, endpoint, ids, allowed, |binding, candidate| {
            self.compare(tenant, binding, candidate)
        })
    }

    /// After restart, count remaining NULLs against the saved commitment.
    /// This discloses no keys and cannot recreate a write plan. A preview
    /// never establishes column types, completion or cutover eligibility.
    pub fn preview_candidate_while(
        &self,
        tenant: &Name,
        endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
        allowed: &dyn Fn() -> bool,
    ) -> Result<BackfillPreview, Error> {
        self.inspect_while(tenant, endpoint, ids, allowed, |binding, candidate| {
            self.preview(tenant, binding, candidate)
        })
    }

    fn inspect_while<T>(
        &self,
        tenant: &Name,
        endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
        allowed: &dyn Fn() -> bool,
        inspect: impl FnOnce(AuditBinding, &Captured) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.require_row_evidence()?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        let session = open_private_table(endpoint, TABLE, CANDIDATE_COLUMNS.len())?;
        let binding = audit_binding(&session)?;
        self.check_binding(tenant, binding)?;
        let candidate = capture_native_while(tenant, &session, ids, &CANDIDATE_COLUMNS, allowed)?;
        let result = inspect(binding, &candidate)?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        Ok(result)
    }

    fn require_row_evidence(&self) -> Result<(), Error> {
        // The pinned client's descriptor cannot establish the new column's
        // type. Zero rows cannot supply any decoded marker evidence.
        if self.row_count == 0 {
            return Err(Error::Schema);
        }
        Ok(())
    }

    fn check_binding(&self, tenant: &Name, binding: AuditBinding) -> Result<(), Error> {
        if self.binding != binding_digest(tenant, binding)
            || binding.schema_revision <= self.generation
        {
            return Err(Error::Scope);
        }
        Ok(())
    }

    fn compare(
        &self,
        tenant: &Name,
        binding: AuditBinding,
        candidate: &Captured,
    ) -> Result<MigrationComparison, Error> {
        if self.preview(tenant, binding, candidate)?.pending_rows != 0 {
            return Err(Error::Schema);
        }
        Ok(MigrationComparison {
            source_generation: self.generation,
            candidate_generation: candidate.generation,
            counts: candidate.counts,
        })
    }

    fn preview(
        &self,
        tenant: &Name,
        binding: AuditBinding,
        candidate: &Captured,
    ) -> Result<BackfillPreview, Error> {
        self.require_row_evidence()?;
        self.check_binding(tenant, binding)?;
        candidate.check_migration_versions(self.generation, binding.schema_revision)?;
        if candidate.rows.len() != usize::from(self.row_count)
            || rows_digest(&candidate.rows)? != self.rows
        {
            return Err(Error::Rejected);
        }
        let mut pending = 0;
        for row in &candidate.rows {
            let (_, expected) = classify(tenant, row)?;
            match row.values.get(6..) {
                Some([Scalar::Null]) => pending += 1,
                Some([Scalar::Text(actual)]) if actual == &expected => {}
                _ => return Err(Error::Schema),
            }
        }
        Ok(BackfillPreview::from_capture(candidate, pending))
    }
}

impl LegacySnapshot {
    /// Evidence summarizes stable logical fields from a complete audited source.
    /// It does not preserve raw rows or grant permission to resume any writes.
    pub fn commitment(&self) -> Result<AuditCommitment, Error> {
        commit(&self.tenant, self.binding, &self.source)
    }
}

fn commit(
    tenant: &Name,
    binding: AuditBinding,
    capture: &Captured,
) -> Result<AuditCommitment, Error> {
    let row_count = u16::try_from(capture.rows.len()).map_err(|_| Error::Rejected)?;
    if binding.schema_revision == 0 || binding.schema_revision > capture.generation {
        return Err(Error::Schema);
    }
    Ok(AuditCommitment {
        binding: binding_digest(tenant, binding),
        rows: rows_digest(&capture.rows)?,
        schema_revision: binding.schema_revision,
        generation: capture.generation,
        row_count,
    })
}

fn binding_digest(tenant: &Name, binding: AuditBinding) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(BINDING_DOMAIN);
    let tenant = tenant.as_str().as_bytes();
    // Name has a 128-byte limit established at construction.
    hash.update([tenant.len() as u8]);
    hash.update(tenant);
    let (station, sector, rack, epoch, table) = binding.rack;
    hash.update(station);
    hash.update(sector);
    hash.update(rack);
    hash.update(epoch.to_be_bytes());
    hash.update(table.to_be_bytes());
    hash.finalize().into()
}

fn rows_digest(rows: &[ProjectedRow]) -> Result<[u8; 32], Error> {
    let mut hash = Sha256::new();
    hash.update(ROWS_DOMAIN);
    let count = u16::try_from(rows.len()).map_err(|_| Error::UnexpectedReply)?;
    hash.update(count.to_be_bytes());
    let mut last = 0;
    for row in rows {
        if row.row <= last {
            return Err(Error::UnexpectedReply);
        }
        last = row.row;
        let Some(
            [Scalar::Text(key), Scalar::Integer(revision), Scalar::Integer(protocol), Scalar::Bytes(payload), Scalar::Integer(quota), Scalar::Boolean(active)],
        ) = row.values.get(..6)
        else {
            return Err(Error::Schema);
        };
        hash.update(row.row.to_be_bytes());
        sized(&mut hash, key.as_bytes())?;
        hash.update(revision.to_be_bytes());
        hash.update(protocol.to_be_bytes());
        sized(&mut hash, payload)?;
        hash.update(quota.to_be_bytes());
        hash.update([u8::from(*active)]);
    }
    Ok(hash.finalize().into())
}

fn sized(hash: &mut Sha256, bytes: &[u8]) -> Result<(), Error> {
    let length = u32::try_from(bytes.len()).map_err(|_| Error::Schema)?;
    hash.update(length.to_be_bytes());
    hash.update(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> ProjectedRow {
        ProjectedRow {
            row: 1,
            version: 4,
            values: vec![
                Scalar::Text("a|eu|shop|one|items".into()),
                Scalar::Integer(1),
                Scalar::Integer(2),
                Scalar::Bytes(b"\x0aGET /items".to_vec()),
                Scalar::Integer(64),
                Scalar::Boolean(true),
            ],
        }
    }

    #[test]
    fn canonical_record_rejects_trailing_bytes_wrong_schema_and_count() {
        let t = Name::parse("owner").unwrap();
        let capture = Captured {
            generation: 10,
            rows: vec![],
            counts: Default::default(),
        };
        let audit = commit(
            &t,
            AuditBinding {
                rack: ([1; 16], [2; 16], [3; 16], 4, 5),
                schema_revision: 6,
            },
            &capture,
        )
        .unwrap();
        let exact = audit.encode();
        assert_eq!(AuditCommitment::decode(&exact), Ok(audit));
        assert_eq!(
            AuditCommitment::decode(&[exact.as_slice(), &[0]].concat()),
            Err(Error::Schema)
        );
        for (index, value) in [(0, 0), (79, 20), (89, 129)] {
            let mut bad = exact;
            bad[index] = value;
            assert_eq!(AuditCommitment::decode(&bad), Err(Error::Schema));
        }
    }

    #[test]
    fn a_portable_empty_source_is_diagnostic_only() {
        let tenant = Name::parse("a").unwrap();
        let old = AuditBinding {
            rack: ([1; 16], [2; 16], [3; 16], 4, 5),
            schema_revision: 8,
        };
        let before = Captured {
            generation: 9,
            rows: vec![],
            counts: Default::default(),
        };
        let data = commit(&tenant, old, &before).unwrap().encode();
        let restored = AuditCommitment::decode(&data).unwrap();
        assert_eq!(restored.row_count(), 0);
        let after = Captured {
            generation: 11,
            ..before
        };
        let new = AuditBinding {
            schema_revision: 10,
            ..old
        };
        assert_eq!(restored.compare(&tenant, new, &after), Err(Error::Schema));
        assert_eq!(
            restored.verify_candidate_while(
                &tenant,
                "/dev/null/never-open",
                &[[0; 16]; AUDIT_REQUESTS],
                &|| panic!("empty evidence must be rejected before candidate access")
            ),
            Err(Error::Schema)
        );
    }

    #[test]
    fn restored_commitment_rejects_wrong_rack_rewind_changed_content_and_partial_backfill() {
        let t = Name::parse("a").unwrap();
        let original = row();
        let before = Captured {
            generation: 10,
            rows: vec![original.clone()],
            counts: Default::default(),
        };
        let old = AuditBinding {
            rack: ([1; 16], [2; 16], [3; 16], 4, 5),
            schema_revision: 6,
        };
        let encoded = commit(&t, old, &before).unwrap().encode();
        let checkpoint = AuditCommitment::decode(&encoded).unwrap();
        let new = AuditBinding {
            schema_revision: 11,
            ..old
        };
        let mut fill = original;
        fill.version = 12;
        fill.values.push(Scalar::Text("a|eu|shop|one|".into()));
        let mut after = Captured {
            generation: 12,
            rows: vec![fill],
            counts: Default::default(),
        };
        assert_eq!(
            checkpoint
                .compare(&t, new, &after)
                .unwrap()
                .candidate_generation,
            12
        );
        assert_eq!(checkpoint.compare(&t, old, &after), Err(Error::Scope));
        assert_eq!(
            checkpoint.compare(&Name::parse("b").unwrap(), new, &after),
            Err(Error::Scope)
        );
        let mut restored = new;
        restored.rack.3 += 1;
        assert_eq!(checkpoint.compare(&t, restored, &after), Err(Error::Scope));
        let swapped = AuditBinding {
            rack: ([1; 16], [2; 16], [6; 16], 4, 5),
            ..new
        };
        assert_eq!(checkpoint.compare(&t, swapped, &after), Err(Error::Scope));
        after.rows[0].version = 11;
        assert_eq!(checkpoint.compare(&t, new, &after), Err(Error::Schema));
        after.rows[0].version = 12;
        after.rows[0].values[6] = Scalar::Null;
        assert_eq!(checkpoint.compare(&t, new, &after), Err(Error::Schema));
        after.rows[0].values[6] = Scalar::Text("a|eu|shop|one|".into());
        after.rows[0].values[4] = Scalar::Integer(65);
        assert_eq!(checkpoint.compare(&t, new, &after), Err(Error::Rejected));
    }

    #[test]
    fn portable_preview_checks_every_receipt_across_a_partial_batch() {
        let tenant = Name::parse("a").unwrap();
        let old = AuditBinding {
            rack: ([1; 16], [2; 16], [3; 16], 4, 5),
            schema_revision: 6,
        };
        let new = AuditBinding {
            schema_revision: 12,
            ..old
        };
        let mut rows = Vec::new();
        for id in 1..=14 {
            let mut service = row();
            service.row = id;
            service.values[0] = Scalar::Text(format!("a|eu|shop|one|svc{id}"));
            service.values[5] = Scalar::Boolean(id != 14);
            rows.push(service);
        }
        for key in [
            "|publication|a|eu|shop|one|00000000000000000000000000000003",
            "|batch-revision|a|eu|shop|one",
            "|batch-revision|a|eu|shop|one|1",
        ] {
            rows.push(ProjectedRow {
                row: rows.len() as u64 + 1,
                version: 4,
                values: vec![
                    Scalar::Text(key.into()),
                    Scalar::Integer(1),
                    Scalar::Integer(0),
                    Scalar::Bytes(vec![1; 32]),
                    Scalar::Integer(0),
                    Scalar::Boolean(false),
                ],
            });
        }
        let mut capture = Captured {
            generation: 10,
            rows,
            counts: crate::migration_audit::AuditCounts {
                active: 13,
                tombstones: 1,
                publication_receipts: 1,
                revision_fences: 1,
                revision_receipts: 1,
            },
        };
        let saved =
            AuditCommitment::decode(&commit(&tenant, old, &capture).unwrap().encode()).unwrap();
        assert_eq!(
            saved.preview_candidate_while(
                &tenant,
                "/dev/null/closed",
                &[[0; 16]; AUDIT_REQUESTS],
                &|| false
            ),
            Err(Error::Rejected)
        );
        capture.generation = 13;
        for r in &mut capture.rows {
            r.version = 11;
            r.values.push(Scalar::Null);
        }
        assert_eq!(
            saved.preview(&tenant, new, &capture).unwrap().pending_rows,
            17
        );
        for r in &mut capture.rows[..16] {
            r.version = 13;
            r.values[6] = Scalar::Text(if r.row <= 13 { "a|eu|shop|one|" } else { "-" }.into());
        }
        assert_eq!(
            saved.preview(&tenant, new, &capture).unwrap().pending_rows,
            1
        );
        assert_eq!(saved.compare(&tenant, new, &capture), Err(Error::Schema));
        for i in 14..17 {
            capture.rows[i].values[3] = Scalar::Bytes(vec![2; 32]);
            assert_eq!(saved.preview(&tenant, new, &capture), Err(Error::Rejected));
            capture.rows[i].values[3] = Scalar::Bytes(vec![1; 32]);
        }
        capture.generation = 14;
        capture.rows[16].version = 14;
        capture.rows[16].values[6] = Scalar::Text("a|eu|shop|one|".into());
        assert_eq!(saved.preview(&tenant, new, &capture), Err(Error::Schema));
        capture.rows[16].values[6] = Scalar::Text("-".into());
        assert_eq!(
            saved.preview(&tenant, new, &capture).unwrap().pending_rows,
            0
        );
        assert_eq!(
            saved.compare(&tenant, new, &capture).unwrap().counts,
            capture.counts
        );
    }

    #[test]
    fn digest_preserves_logical_values_and_row_ids_not_physical_versions_or_tag() {
        let original = row();
        let expected = rows_digest(std::slice::from_ref(&original)).unwrap();
        let mut next = original.clone();
        next.version = 100;
        next.values.push(Scalar::Text("a|eu|shop|one|".into()));
        assert_eq!(rows_digest(&[next]).unwrap(), expected);
        for (column, value) in [
            (0, Scalar::Text("b|eu|shop|one|items".into())),
            (1, Scalar::Integer(2)),
            (2, Scalar::Integer(3)),
            (3, Scalar::Bytes(b"\x0aGET /notes".to_vec())),
            (4, Scalar::Integer(65)),
            (5, Scalar::Boolean(false)),
        ] {
            let mut changed = original.clone();
            changed.values[column] = value;
            assert_ne!(rows_digest(&[changed]).unwrap(), expected);
        }
        let mut changed = original.clone();
        changed.row = 2;
        assert_ne!(rows_digest(&[changed]).unwrap(), expected);
        assert!(rows_digest(&[original.clone(), original]).is_err());
    }
}
