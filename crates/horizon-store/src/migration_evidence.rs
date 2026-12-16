//! Portable migration read evidence. Commitments include every logical row,
//! not the native CAS versions, and never expose contents or authorize writes.
use crate::migration_audit::{AuditBinding, Captured, LegacySnapshot};
use crate::Error;
use horizon_core::catalogue::Name;
use libssdb::client::{ProjectedRow, Scalar};
use sha2::{Digest, Sha256};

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
