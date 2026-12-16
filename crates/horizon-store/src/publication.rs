//! Same-table mutation and durable receipt for metadata publication.
//! Callers authenticate the signed object before passing its digest here.
use super::{
    encode_operations, ensure_origin, mutation, nonce::ReceiptState, read_error, scoped_key,
    successor, values, Error, Manifest, Store, Stored, COLUMNS,
};
use horizon_core::catalogue::{Name, ServiceKey};
use libssdb::client::{decode_scalars, Change, Operation, Outcome, Scalar, ScalarRef};
use std::{fmt::Write, num::NonZeroU64};

pub struct Publication<'a> {
    pub service: &'a ServiceKey,
    pub revision: i64,
    pub nonce: [u8; 16],
    /// SHA-256 of the exact signed announcement bytes.
    pub digest: [u8; 32],
}

pub enum Target<'a> {
    Create(NonZeroU64),
    Revise(&'a Stored),
}

impl Store {
    /// Atomically insert or revise the service and reserve its app-scoped
    /// nonce. Neither change can land without the other. Never retry an
    /// uncertain result: use the independent receipt read.
    pub fn commit_publication(
        &self,
        request_id: [u8; 16],
        target: Target<'_>,
        nonce_row: NonZeroU64,
        publication: &Publication<'_>,
        manifest: &Manifest,
    ) -> Result<u64, Error> {
        let service = scoped_key(&self.tenant, publication.service)?;
        let key = receipt_key(&self.tenant, publication)?;
        let encoded = encode_operations(manifest)?;
        let catalogue = values(&service, publication.revision, manifest, &encoded, true);
        let receipt = receipt_values(&key, publication);
        let (row, version) = match target {
            Target::Create(row) if publication.revision == 1 => (row, None),
            Target::Create(_) => return Err(Error::Rejected),
            Target::Revise(current) => {
                ensure_origin(&self.origin, &current.origin)?;
                if current.key != *publication.service {
                    return Err(Error::Scope);
                }
                if successor(current.revision, current.active)? != publication.revision {
                    return Err(Error::Rejected);
                }
                (current.row, Some(current.row_version))
            }
        };
        let changes = ordered_changes(row, version, nonce_row, &catalogue, &receipt)?;
        mutation(
            self.session
                .submit(request_id, &Operation::Commit { changes: &changes }),
        )
    }

    /// Independent read only. A result does not grant permission to replay
    /// or establish that the service is still active at that revision.
    pub fn inspect_publication(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        publication: &Publication<'_>,
    ) -> Result<ReceiptState, Error> {
        let key = receipt_key(&self.tenant, publication)?;
        let Some(row) = self
            .session
            .locate(locate_id, 0, ScalarRef::Text(&key))
            .map_err(read_error)?
        else {
            return Ok(ReceiptState::NotFound);
        };
        let Outcome::Data { version, bytes } = self
            .session
            .read(read_id, row, &COLUMNS)
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        if row == 0 || version == 0 {
            return Err(Error::UnexpectedReply);
        }
        compare_receipt(
            &key,
            publication,
            &decode_scalars(&bytes).map_err(read_error)?,
        )
    }
}

fn receipt_key(tenant: &Name, publication: &Publication<'_>) -> Result<String, Error> {
    let _ = scoped_key(tenant, publication.service)?;
    if publication.nonce == [0; 16] || publication.digest == [0; 32] || publication.revision < 1 {
        return Err(Error::InvalidManifest);
    }
    let app = &publication.service.app;
    // Only this metadata species starts with '|'; names reject that byte.
    // The service is not part of the key: replay is fenced across an app.
    let mut key = format!(
        "|publication|{}|{}|{}|{}|",
        tenant.as_str(),
        app.zone.zone.as_str(),
        app.app.as_str(),
        app.deployment.as_str()
    );
    for byte in publication.nonce {
        write!(key, "{byte:02x}").map_err(|_| Error::InvalidManifest)?;
    }
    Ok(key)
}

fn receipt_values<'a>(key: &'a str, entry: &'a Publication<'_>) -> [ScalarRef<'a>; 6] {
    [
        ScalarRef::Text(key),
        ScalarRef::Integer(entry.revision),
        ScalarRef::Integer(0),
        ScalarRef::Bytes(&entry.digest),
        ScalarRef::Integer(0),
        ScalarRef::Boolean(false),
    ]
}

fn compare_receipt(
    key: &str,
    entry: &Publication<'_>,
    values: &[Scalar],
) -> Result<ReceiptState, Error> {
    let [Scalar::Text(found), Scalar::Integer(revision), Scalar::Integer(0), Scalar::Bytes(digest), Scalar::Integer(0), Scalar::Boolean(false)] =
        values
    else {
        return Err(Error::Schema);
    };
    if found != key || *revision < 1 || digest.len() != 32 || digest.iter().all(|byte| *byte == 0) {
        return Err(Error::Schema);
    }
    if *revision == entry.revision && digest.as_slice() == entry.digest {
        Ok(ReceiptState::Exact)
    } else {
        Ok(ReceiptState::Conflicting)
    }
}

fn ordered_changes<'a>(
    service_row: NonZeroU64,
    version: Option<NonZeroU64>,
    nonce_row: NonZeroU64,
    service: &'a [ScalarRef<'a>],
    receipt: &'a [ScalarRef<'a>],
) -> Result<[Change<'a>; 2], Error> {
    if service_row == nonce_row {
        return Err(Error::Rejected);
    }
    let change = match version {
        Some(version) => Change::Update {
            row: service_row.get(),
            version: version.get(),
            values: service,
        },
        None => Change::Insert {
            row: service_row.get(),
            values: service,
        },
    };
    let record = Change::Insert {
        row: nonce_row.get(),
        values: receipt,
    };
    Ok(if service_row < nonce_row {
        [change, record]
    } else {
        [record, change]
    })
}
