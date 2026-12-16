//! Local operator-only catalogue audit and one-shot native backfill. Not
//! a discovery endpoint, application write grant, or cutover.
use super::{decode_row, mutation, open_private_table, read_error, Error, COLUMNS, TABLE};
use horizon_core::catalogue::{AppKey, Name, ServiceKey, ZoneKey};
use libssdb::client::{
    decode_count, Change, Compare, Filter, Operation, Outcome, ProjectedPage, ProjectedRow, Scalar,
    ScalarRef, Session,
};
use std::{cell::RefCell, collections::BTreeSet, num::NonZeroU64, path::Path, sync::Arc};

const MAX_COMMIT_ROWS: usize = 16;
pub(crate) const CANDIDATE_COLUMNS: [u8; 7] = [0, 1, 2, 3, 4, 5, 6];
const PAGE_ROWS: u8 = 8;
pub(crate) const MAX_ROWS: u16 = 128;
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
        let capture = self.snapshot(ids)?;
        Ok((capture.source.generation, capture.source.counts))
    }

    /// Keep a verified source snapshot in memory across the operator's
    /// separately authorized migration. No records or credentials are exported.
    pub fn snapshot(&self, ids: &[[u8; 16]; AUDIT_REQUESTS]) -> Result<LegacySnapshot, Error> {
        let binding = audit_binding(&self.session)?;
        let source = capture_native(&self.tenant, &self.session, ids, &COLUMNS)?;
        if source
            .rows
            .iter()
            .any(|row| row.values.len() != COLUMNS.len())
            || binding.schema_revision > source.generation
        {
            return Err(Error::Schema);
        }
        Ok(LegacySnapshot {
            tenant: self.tenant.clone(),
            binding,
            source,
            writes: BackfillWrites::default(),
            source_audit_ids: *ids,
            candidate_audit_ids: RefCell::new(BTreeSet::new()),
        })
    }
}

/// Opaque verified read evidence. It is never a deployment or migration grant.
pub struct LegacySnapshot {
    pub(crate) tenant: Name,
    pub(crate) binding: AuditBinding,
    pub(crate) source: Captured,
    writes: BackfillWrites,
    source_audit_ids: [[u8; 16]; AUDIT_REQUESTS],
    candidate_audit_ids: RefCell<BTreeSet<[u8; 16]>>,
}

/// Diagnostic evidence only; there is no production cutover API in this module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MigrationComparison {
    pub source_generation: u64,
    pub candidate_generation: u64,
    pub counts: AuditCounts,
}

/// Read-only description of remaining work, with no row IDs or values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackfillPreview {
    pub candidate_generation: u64,
    pub pending_rows: usize,
    progress: BackfillProgress,
}

/// Read-only observation, not schema certification or permission to write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackfillProgress {
    EmptySource,
    NeedsMarkers { rows: usize },
    MarkersPresent { rows: usize },
}

impl BackfillPreview {
    pub fn progress(&self) -> BackfillProgress {
        self.progress
    }
}

// Scope this history to the non-cloneable source snapshot. Each successful
// batch permanently removes at least one row from the pending set.
#[derive(Default)]
struct BackfillWrites {
    uncertain: bool,
    requests: BTreeSet<[u8; 16]>,
    acknowledged: Vec<(u64, u64)>,
}

impl BackfillWrites {
    fn submit_once(
        &mut self,
        request: [u8; 16],
        generation: u64,
        rows: &[(ProjectedRow, String)],
        submit: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<u64, Error> {
        if self.uncertain {
            return Err(Error::MutationUnknown);
        }
        if !self.requests.insert(request) {
            return Err(Error::Rejected);
        }
        // Fail closed even if the submission unwinds. Only a definite
        // rejection or an advancing acknowledgement permits more work.
        self.uncertain = true;
        let committed = match submit() {
            Ok(version) if version > generation => version,
            Err(Error::Rejected) => {
                // A rejected native request can still consume its replay ID.
                // Keep it reserved for the lifetime of this snapshot.
                self.uncertain = false;
                return Err(Error::Rejected);
            }
            _ => return Err(Error::MutationUnknown),
        };
        self.acknowledged
            .extend(rows.iter().map(|(row, _)| (row.row, committed)));
        self.uncertain = false;
        Ok(committed)
    }

    fn check_readback(&self, candidate: &Captured) -> Result<(), Error> {
        for &(id, version) in &self.acknowledged {
            let index = candidate
                .rows
                .binary_search_by_key(&id, |row| row.row)
                .map_err(|_| Error::Rejected)?;
            let row = &candidate.rows[index];
            if row.version != version || !matches!(row.values.get(6), Some(Scalar::Text(_))) {
                return Err(Error::Rejected);
            }
        }
        Ok(())
    }
}

/// One native maintenance commit, not reusable or cloneable. No cutover
/// or serving permission accompanies the result. Dropping sends nothing.
pub struct BackfillBatch<'a> {
    exclusive_snapshot: &'a mut LegacySnapshot,
    session: Session,
    expected_generation: u64,
    audit_ids: [[u8; 16]; AUDIT_REQUESTS],
    rows: Vec<(ProjectedRow, String)>,
}

impl BackfillBatch<'_> {
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Consumes the batch regardless of outcome. On any error, especially a
    /// lost reply, reconcile with a fresh full preview. MutationUnknown
    /// permanently limits this snapshot to read-only diagnostics. Never
    /// replay this batch, including after a process restart.
    pub fn submit(self, request_id: [u8; 16]) -> Result<u64, Error> {
        if !fresh_commit_id(
            request_id,
            &self.exclusive_snapshot.source_audit_ids,
            &self.audit_ids,
            &self.exclusive_snapshot.candidate_audit_ids.borrow(),
        ) {
            return Err(Error::Rejected);
        }
        let fields = self
            .rows
            .iter()
            .map(|(row, marker)| backfill_fields(row, marker))
            .collect::<Result<Vec<_>, _>>()?;
        let changes = self
            .rows
            .iter()
            .zip(&fields)
            .map(|((row, _), values)| Change::Update {
                row: row.row,
                version: row.version,
                values,
            })
            .collect::<Vec<_>>();
        self.exclusive_snapshot.writes.submit_once(
            request_id,
            self.expected_generation,
            &self.rows,
            || {
                mutation(
                    self.session
                        .submit(request_id, &Operation::Commit { changes: &changes }),
                )
            },
        )
    }
}

fn fresh_commit_id(
    request_id: [u8; 16],
    source_ids: &[[u8; 16]; AUDIT_REQUESTS],
    candidate_ids: &[[u8; 16]; AUDIT_REQUESTS],
    previous_candidate_ids: &BTreeSet<[u8; 16]>,
) -> bool {
    request_id != [0; 16]
        && !source_ids.contains(&request_id)
        && !candidate_ids.contains(&request_id)
        && !previous_candidate_ids.contains(&request_id)
}

fn first_chunk(
    candidate: &Captured,
    pending: Vec<(usize, String)>,
) -> Result<Vec<(ProjectedRow, String)>, Error> {
    pending
        .into_iter()
        .take(MAX_COMMIT_ROWS)
        .map(|(index, marker)| {
            candidate
                .rows
                .get(index)
                .cloned()
                .map(|row| (row, marker))
                .ok_or(Error::UnexpectedReply)
        })
        .collect()
}

fn backfill_fields<'a>(
    row: &'a ProjectedRow,
    marker: &'a str,
) -> Result<[ScalarRef<'a>; 7], Error> {
    let [Scalar::Text(key), Scalar::Integer(revision), Scalar::Integer(protocol), Scalar::Bytes(bytes), Scalar::Integer(quota), Scalar::Boolean(active), Scalar::Null] =
        row.values.as_slice()
    else {
        return Err(Error::Schema);
    };
    if row.row == 0 || row.version == 0 {
        return Err(Error::UnexpectedReply);
    }
    Ok([
        ScalarRef::Text(key),
        ScalarRef::Integer(*revision),
        ScalarRef::Integer(*protocol),
        ScalarRef::Bytes(bytes),
        ScalarRef::Integer(*quota),
        ScalarRef::Boolean(*active),
        ScalarRef::Text(marker),
    ])
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct AuditBinding {
    pub(crate) rack: ([u8; 16], [u8; 16], [u8; 16], u64, u64),
    pub(crate) schema_revision: u64,
}

impl LegacySnapshot {
    /// Compare a candidate on the exact same private Rack identity and table.
    /// Reject missing, stale, misclassified or mutated records; retain previous
    /// data and do not configure any store based on this diagnostic alone.
    pub fn verify_backfill(
        &self,
        candidate_endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<MigrationComparison, Error> {
        // Counts and a newer descriptor cannot establish whether an empty
        // candidate has a usable membership marker column.
        if self.source.rows.is_empty() {
            return Err(Error::Schema);
        }
        let (_, candidate) = self.read_candidate(candidate_endpoint, ids)?;
        compare_backfill(&self.tenant, &self.source, &candidate)
    }

    /// Inspect a migrated table without writing or enabling serving.
    pub fn preview_backfill(
        &self,
        candidate_endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<BackfillPreview, Error> {
        let (_, candidate) = self.read_candidate(candidate_endpoint, ids)?;
        preview_captured(&self.tenant, &self.source, &candidate)
    }

    /// Prepare at most one ordered NSOE Commit using the candidate's exact
    /// row versions. Trusted local operators must independently quiesce all
    /// writers before snapshot, schema upgrade, and backfill and use the
    /// separately provisioned private SSDB maintenance write authority.
    /// No exclusivity over other processes is acquired by this method.
    pub fn prepare_backfill_batch_in_quiesced_scope(
        &mut self,
        candidate_endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<Option<BackfillBatch<'_>>, Error> {
        if self.writes.uncertain {
            return Err(Error::MutationUnknown);
        }
        let (session, candidate) = self.read_candidate(candidate_endpoint, ids)?;
        let pending = pending_backfill(&self.tenant, &self.source, &candidate)?;
        if pending.is_empty() {
            return Ok(None);
        }
        let rows = first_chunk(&candidate, pending)?;
        Ok(Some(BackfillBatch {
            exclusive_snapshot: self,
            session,
            expected_generation: candidate.generation,
            audit_ids: *ids,
            rows,
        }))
    }

    fn read_candidate(
        &self,
        candidate_endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<(Session, Captured), Error> {
        // The same private Rack replay scope spans the source and candidate.
        {
            let mut seen = self.candidate_audit_ids.borrow_mut();
            if !all_fresh(ids)
                || ids.iter().any(|id| {
                    self.source_audit_ids.contains(id)
                        || self.writes.requests.contains(id)
                        || seen.contains(id)
                })
            {
                return Err(Error::Rejected);
            }
            // Reserve before any operation can consume one of these IDs.
            seen.extend(ids.iter().copied());
        }
        let session = open_private_table(candidate_endpoint, TABLE, CANDIDATE_COLUMNS.len())?;
        let binding = audit_binding(&session)?;
        if binding.rack != self.binding.rack || binding.schema_revision <= self.source.generation {
            return Err(Error::Scope);
        }
        let candidate = capture_native(&self.tenant, &session, ids, &CANDIDATE_COLUMNS)?;
        candidate.check_migration_versions(self.source.generation, binding.schema_revision)?;
        self.writes.check_readback(&candidate)?;
        Ok((session, candidate))
    }
}

pub(crate) fn audit_binding(session: &Session) -> Result<AuditBinding, Error> {
    let endpoint = session.endpoint();
    let table = endpoint
        .tables
        .iter()
        .find(|table| table.id == endpoint.table && table.name == TABLE)
        .ok_or(Error::Schema)?;
    Ok(AuditBinding {
        rack: (
            endpoint.building,
            endpoint.floor,
            endpoint.flat,
            endpoint.epoch,
            endpoint.table,
        ),
        schema_revision: table.revision,
    })
}

pub(crate) fn capture_native(
    tenant: &Name,
    session: &Session,
    ids: &[[u8; 16]; AUDIT_REQUESTS],
    columns: &[u8],
) -> Result<Captured, Error> {
    capture_native_while(tenant, session, ids, columns, &|| true)
}

pub(crate) fn capture_native_while(
    tenant: &Name,
    session: &Session,
    ids: &[[u8; 16]; AUDIT_REQUESTS],
    columns: &[u8],
    allowed: &dyn Fn() -> bool,
) -> Result<Captured, Error> {
    capture(
        tenant,
        ids,
        allowed,
        |id, active| count_native(session, id, active),
        |id, after| {
            session
                .projection_page(id, columns, after, PAGE_ROWS)
                .map_err(read_error)
        },
    )
}

fn preview_captured(
    tenant: &Name,
    source: &Captured,
    candidate: &Captured,
) -> Result<BackfillPreview, Error> {
    let pending_rows = pending_backfill(tenant, source, candidate)?.len();
    Ok(BackfillPreview::from_capture(candidate, pending_rows))
}

impl BackfillPreview {
    pub(crate) fn from_capture(candidate: &Captured, pending_rows: usize) -> Self {
        let progress = match (candidate.rows.len(), pending_rows) {
            (0, _) => BackfillProgress::EmptySource,
            (rows, 0) => BackfillProgress::MarkersPresent { rows },
            (_, rows) => BackfillProgress::NeedsMarkers { rows },
        };
        Self {
            candidate_generation: candidate.generation,
            pending_rows,
            progress,
        }
    }
}

fn compare_backfill(
    tenant: &Name,
    source: &Captured,
    candidate: &Captured,
) -> Result<MigrationComparison, Error> {
    if !pending_backfill(tenant, source, candidate)?.is_empty() {
        return Err(Error::Schema);
    }
    Ok(MigrationComparison {
        source_generation: source.generation,
        candidate_generation: candidate.generation,
        counts: source.counts,
    })
}

/// A row with the correct marker is already reconciled. Only native NULL
/// is eligible for fill; a conflicting non-null value must never be repaired
/// by silently overwriting evidence. Verify the whole catalogue first.
fn pending_backfill(
    tenant: &Name,
    source: &Captured,
    candidate: &Captured,
) -> Result<Vec<(usize, String)>, Error> {
    if candidate.generation <= source.generation
        || source.counts != candidate.counts
        || source.rows.len() != candidate.rows.len()
    {
        return Err(Error::Rejected);
    }
    let mut pending = Vec::new();
    for (index, (old, new)) in source.rows.iter().zip(&candidate.rows).enumerate() {
        if old.row != new.row
            || new.version < old.version
            || old.values.len() != COLUMNS.len()
            || new.values.get(..6) != Some(old.values.as_slice())
        {
            return Err(Error::Rejected);
        }
        let (_, marker) = classify(tenant, old)?;
        match new.values.get(6..) {
            Some([Scalar::Null]) => pending.push((index, marker)),
            // The marker was introduced as NULL. A persisted marker must
            // have advanced this row, not just the table generation.
            Some([Scalar::Text(actual)]) if actual == &marker => {
                if new.version == old.version {
                    return Err(Error::Rejected);
                }
            }
            _ => return Err(Error::Schema),
        }
    }
    Ok(pending)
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
fn all_fresh(ids: &[[u8; 16]; AUDIT_REQUESTS]) -> bool {
    !ids.contains(&[0; 16]) && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}

fn capture(
    tenant: &Name,
    ids: &[[u8; 16]; AUDIT_REQUESTS],
    allowed: &dyn Fn() -> bool,
    mut count: impl FnMut([u8; 16], bool) -> Result<(u64, u16), Error>,
    mut page: impl FnMut([u8; 16], Option<u64>) -> Result<ProjectedPage, Error>,
) -> Result<Captured, Error> {
    if !all_fresh(ids) {
        return Err(Error::Rejected);
    }
    if !allowed() {
        return Err(Error::Rejected);
    }
    let (generation, active) = count(ids[0], true)?;
    if !allowed() {
        return Err(Error::Rejected);
    }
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
        if !allowed() {
            return Err(Error::Rejected);
        }
        let result = page(*id, cursor)?;
        let length = result.rows.len();
        if result.generation != generation || length > usize::from(PAGE_ROWS) {
            return Err(Error::Rejected);
        }
        let mut last = cursor;
        for row in result.rows {
            if row.row <= last.unwrap_or(0)
                || row.version > generation
                || rows.len() == usize::from(total)
            {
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
            // A final native read may have returned after the operator's
            // window closed. A complete page is not permission to disclose it.
            if !allowed() {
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

pub(crate) struct Captured {
    pub(crate) generation: u64,
    pub(crate) rows: Vec<ProjectedRow>,
    pub(crate) counts: AuditCounts,
}

impl Captured {
    // GRID rewrites rows with NULL before publishing the new schema in
    // a separate commit. Only a subsequent write can persist a marker.
    // A later unrelated Rack commit cannot establish either transition.
    pub(crate) fn check_migration_versions(&self, baseline: u64, schema: u64) -> Result<(), Error> {
        if schema <= baseline || schema > self.generation {
            return Err(Error::Schema);
        }
        for row in &self.rows {
            if row.version <= baseline || row.version > self.generation {
                return Err(Error::Rejected);
            }
            match row.values.get(6..) {
                Some([Scalar::Null]) if row.version < schema => {}
                Some([Scalar::Text(_)]) if row.version > schema => {}
                _ => return Err(Error::Schema),
            }
        }
        Ok(())
    }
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
    let result = capture(tenant, ids, &|| true, count, page)?;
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

pub(crate) fn classify(tenant: &Name, row: &ProjectedRow) -> Result<(RowKind, String), Error> {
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
    fn revoked_audit_budget_never_starts_another_count_or_page() {
        use std::cell::Cell;
        for budget in 0..=2 {
            let spent = Cell::new(0);
            let result = capture(
                &tenant(),
                &ids(),
                &|| spent.get() < budget,
                |_, active| {
                    spent.set(spent.get() + 1);
                    Ok((9, u16::from(active)))
                },
                |_, _| panic!("page started after the budget was gone"),
            );
            assert!(matches!(result, Err(Error::Rejected)));
            assert_eq!(spent.get(), budget);
        }
    }

    #[test]
    fn capture_does_not_disclose_a_terminal_page_after_budget_revocation() {
        use std::cell::Cell;
        let allowed = Cell::new(true);
        let page = Cell::new(0);
        let result = capture(
            &tenant(),
            &ids(),
            &|| allowed.get(),
            |_, active| Ok((9, u16::from(active))),
            |_, _| {
                page.set(page.get() + 1);
                allowed.set(false);
                Ok(ProjectedPage {
                    generation: 9,
                    next_after: None,
                    rows: vec![service(true)],
                })
            },
        );
        assert!(matches!(result, Err(Error::Rejected)));
        assert_eq!(page.get(), 1);
    }

    #[test]
    fn an_empty_local_baseline_cannot_complete_backfill_or_open_a_candidate() {
        let source = Captured {
            generation: 8,
            rows: vec![],
            counts: AuditCounts::default(),
        };
        let candidate = Captured {
            generation: 9,
            rows: vec![],
            counts: AuditCounts::default(),
        };
        let tenant = tenant();
        // An empty planning result is still a valid no-work diagnostic.
        assert_eq!(pending_backfill(&tenant, &source, &candidate), Ok(vec![]));
        let baseline = LegacySnapshot {
            tenant,
            binding: AuditBinding {
                rack: ([1; 16], [2; 16], [3; 16], 4, 5),
                schema_revision: 7,
            },
            source,
            writes: BackfillWrites::default(),
            source_audit_ids: ids(),
            candidate_audit_ids: RefCell::new(BTreeSet::new()),
        };
        assert_eq!(
            baseline.verify_backfill("/dev/null/never-open", &ids()),
            Err(Error::Schema)
        );
    }

    #[test]
    fn unknown_submission_permanently_blocks_writes_but_allows_readback() {
        let batch = [(service(true), String::from("a|eu|shop|one|"))];
        for outcome in [
            Err(Error::MutationUnknown),
            Err(Error::Unavailable),
            Ok(9),
            Ok(8),
        ] {
            let mut writes = BackfillWrites::default();
            assert_eq!(
                writes.submit_once([250; 16], 9, &batch, || outcome),
                Err(Error::MutationUnknown)
            );
            assert_eq!(
                writes.submit_once([2; 16], 9, &batch, || panic!("replayed")),
                Err(Error::MutationUnknown)
            );
            let mut snapshot = LegacySnapshot {
                tenant: tenant(),
                binding: AuditBinding {
                    rack: ([1; 16], [2; 16], [3; 16], 4, 5),
                    schema_revision: 7,
                },
                source: Captured {
                    generation: 8,
                    rows: vec![service(true)],
                    counts: Default::default(),
                },
                source_audit_ids: ids(),
                candidate_audit_ids: RefCell::new(BTreeSet::new()),
                writes,
            };
            let fresh = ids().map(|mut id| {
                id[0] ^= 0x80;
                id
            });
            let mut collision = fresh;
            collision[0] = [250; 16];
            assert_eq!(
                snapshot.preview_backfill("/dev/null/closed", &collision),
                Err(Error::Rejected)
            );
            assert!(matches!(
                snapshot.prepare_backfill_batch_in_quiesced_scope("/dev/null/closed", &fresh),
                Err(Error::MutationUnknown)
            ));
            assert_eq!(
                snapshot.preview_backfill("/dev/null/closed", &fresh),
                Err(Error::Unavailable)
            );
            assert_eq!(
                snapshot.preview_backfill("/dev/null/closed", &fresh),
                Err(Error::Rejected)
            );
            assert!(snapshot.candidate_audit_ids.borrow().contains(&fresh[0]));
        }
    }

    #[test]
    fn acknowledged_rows_cannot_reappear_as_pending_or_advance_again() {
        let mut writes = BackfillWrites::default();
        let batch = [(service(true), String::from("a|eu|shop|one|"))];
        assert_eq!(
            writes.submit_once([1; 16], 9, &batch, || Err(Error::Rejected)),
            Err(Error::Rejected)
        );
        assert_eq!(
            writes.submit_once([1; 16], 9, &batch, || panic!("reused rejected request")),
            Err(Error::Rejected)
        );
        assert!(writes.requests.contains(&[1; 16]));
        assert_eq!(writes.submit_once([2; 16], 9, &batch, || Ok(10)), Ok(10));
        assert_eq!(
            writes.submit_once([2; 16], 10, &batch, || panic!("duplicate")),
            Err(Error::Rejected)
        );
        let mut candidate = Captured {
            generation: 11,
            rows: vec![],
            counts: Default::default(),
        };
        assert_eq!(writes.check_readback(&candidate), Err(Error::Rejected));
        let mut row = service(true);
        row.version = 10;
        row.values.push(Scalar::Null);
        candidate.rows.push(row);
        assert_eq!(writes.check_readback(&candidate), Err(Error::Rejected));
        candidate.rows[0].values[6] = Scalar::Text(batch[0].1.clone());
        assert_eq!(writes.check_readback(&candidate), Ok(()));
        for version in [9, 11] {
            candidate.rows[0].version = version;
            assert_eq!(writes.check_readback(&candidate), Err(Error::Rejected));
        }
    }

    #[test]
    fn backfill_separates_source_candidate_and_mutation_ids() {
        let source_ids = ids();
        let candidate_ids = source_ids.map(|mut id| {
            id[0] ^= 0x80;
            id
        });
        let baseline = LegacySnapshot {
            tenant: tenant(),
            binding: AuditBinding {
                rack: ([1; 16], [2; 16], [3; 16], 4, 5),
                schema_revision: 7,
            },
            source: Captured {
                generation: 8,
                rows: vec![service(true)],
                counts: AuditCounts {
                    active: 1,
                    ..AuditCounts::default()
                },
            },
            writes: BackfillWrites::default(),
            source_audit_ids: source_ids,
            candidate_audit_ids: RefCell::new(BTreeSet::new()),
        };
        let mut reused = candidate_ids;
        reused[3] = source_ids[5];
        assert_eq!(
            baseline.preview_backfill("/dev/null/never-open", &reused),
            Err(Error::Rejected)
        );
        let previous = BTreeSet::from([[0xfe; 16]]);
        for id in [[0; 16], source_ids[0], candidate_ids[0], [0xfe; 16]] {
            assert!(!fresh_commit_id(id, &source_ids, &candidate_ids, &previous));
        }
        assert!(fresh_commit_id(
            [0xff; 16],
            &source_ids,
            &candidate_ids,
            &previous
        ));
    }

    #[test]
    fn preview_distinguishes_empty_pending_and_all_markers_present() {
        let t = tenant();
        let mut source = Captured {
            generation: 8,
            rows: vec![],
            counts: AuditCounts::default(),
        };
        let mut candidate = Captured {
            generation: 9,
            rows: vec![],
            counts: AuditCounts::default(),
        };
        let preview = preview_captured(&t, &source, &candidate).unwrap();
        assert_eq!(preview.pending_rows, 0);
        assert_eq!(preview.progress(), BackfillProgress::EmptySource);

        source.rows.push(service(true));
        source.counts.active = 1;
        candidate.rows = source.rows.clone();
        candidate.counts = source.counts;
        candidate.rows[0].values.push(Scalar::Null);
        let preview = preview_captured(&t, &source, &candidate).unwrap();
        assert_eq!(preview.pending_rows, 1);
        assert_eq!(
            preview.progress(),
            BackfillProgress::NeedsMarkers { rows: 1 }
        );

        candidate.rows[0].version += 1;
        candidate.rows[0].values[6] = Scalar::Text("a|eu|shop|one|".into());
        let preview = preview_captured(&t, &source, &candidate).unwrap();
        assert_eq!(preview.pending_rows, 0);
        assert_eq!(
            preview.progress(),
            BackfillProgress::MarkersPresent { rows: 1 }
        );
    }

    #[test]
    fn comparison_demands_all_exact_logical_values_and_discriminators() {
        let t = tenant();
        let projected = |generation, rows| Captured {
            generation,
            rows,
            counts: AuditCounts {
                active: 1,
                ..AuditCounts::default()
            },
        };
        let source = service(true);
        let before = projected(8, vec![source.clone()]);
        let mut mapped = source.clone();
        mapped.version = 9;
        mapped.values.push(Scalar::Text("a|eu|shop|one|".into()));
        assert!(compare_backfill(&t, &before, &projected(9, vec![mapped.clone()])).is_ok());
        for (index, field) in [
            (1, Scalar::Integer(2)),
            (5, Scalar::Boolean(false)),
            (6, Scalar::Null),
            (6, Scalar::Text("a|eu|shop|two|".into())),
        ] {
            let mut replacement = mapped.clone();
            replacement.values[index] = field;
            assert!(compare_backfill(&t, &before, &projected(9, vec![replacement])).is_err());
        }
        assert!(compare_backfill(&t, &before, &projected(9, vec![])).is_err());
        assert!(compare_backfill(&t, &before, &projected(8, vec![mapped])).is_err());
    }

    #[test]
    fn resume_only_plans_nulls_and_rejects_conflicting_non_null_markers() {
        let t = tenant();
        let mut source_rows = vec![service(true), service(false)];
        source_rows[1].row = 2;
        source_rows[1].values[0] = Scalar::Text("a|eu|shop|one|retired".into());
        let counts = AuditCounts {
            active: 1,
            tombstones: 1,
            ..AuditCounts::default()
        };
        let source = Captured {
            generation: 8,
            rows: source_rows,
            counts,
        };
        let mut rows = source.rows.clone();
        rows[0].values.push(Scalar::Text("a|eu|shop|one|".into()));
        rows[1].values.push(Scalar::Null);
        let mut candidate = Captured {
            generation: 9,
            rows,
            counts,
        };
        assert_eq!(
            pending_backfill(&t, &source, &candidate),
            Err(Error::Rejected)
        );
        candidate.rows[0].version += 1;
        assert_eq!(
            pending_backfill(&t, &source, &candidate),
            Ok(vec![(1, "-".into())])
        );
        assert!(compare_backfill(&t, &source, &candidate).is_err());
        candidate.rows[0].values[6] = Scalar::Text("foreign".into());
        assert!(pending_backfill(&t, &source, &candidate).is_err());
        candidate.rows[0].values[6] = Scalar::Text("a|eu|shop|one|".into());
        candidate.rows[1].version = 1;
        assert!(pending_backfill(&t, &source, &candidate).is_err());
    }

    #[test]
    fn native_update_changes_only_the_null_marker_and_never_uses_zero_version() {
        let mut row = service(true);
        row.values.push(Scalar::Null);
        let fields = backfill_fields(&row, "a|eu|shop|one|").unwrap();
        assert_eq!(
            fields,
            [
                ScalarRef::Text("a|eu|shop|one|items"),
                ScalarRef::Integer(1),
                ScalarRef::Integer(2),
                ScalarRef::Bytes(b"\x0aGET /items"),
                ScalarRef::Integer(64),
                ScalarRef::Boolean(true),
                ScalarRef::Text("a|eu|shop|one|"),
            ]
        );
        row.version = 0;
        assert_eq!(backfill_fields(&row, "-"), Err(Error::UnexpectedReply));
        row.version = 2;
        row.values[6] = Scalar::Text("wrong".into());
        assert_eq!(backfill_fields(&row, "-"), Err(Error::Schema));
    }

    #[test]
    fn migration_requires_rewrite_then_publication_then_marker() {
        let mut pending = service(false);
        pending.version = 11;
        pending.values.push(Scalar::Null);
        let mut filled = service(true);
        filled.version = 13;
        filled.values.push(Scalar::Text("a|eu|shop|one|".into()));
        let mut candidate = Captured {
            generation: 14,
            rows: vec![pending, filled],
            counts: Default::default(),
        };
        assert_eq!(candidate.check_migration_versions(10, 12), Ok(()));
        for schema in [10, 11, 13, 15] {
            assert!(candidate.check_migration_versions(10, schema).is_err());
        }
        for (index, version) in [(0, 10), (0, 13), (1, 11), (1, 15)] {
            let saved = candidate.rows[index].version;
            candidate.rows[index].version = version;
            assert!(candidate.check_migration_versions(10, 12).is_err());
            candidate.rows[index].version = saved;
        }
    }

    #[test]
    fn backfill_chunks_at_sixteen_using_current_ordered_row_versions() {
        let t = tenant();
        let rows: Vec<_> = (1..=25)
            .map(|id| {
                let mut row = service(true);
                row.row = id;
                row.values[0] = Scalar::Text(format!("a|eu|shop|one|svc{id}"));
                row
            })
            .collect();
        let counts = AuditCounts {
            active: 25,
            ..AuditCounts::default()
        };
        let source = Captured {
            generation: 30,
            rows: rows.clone(),
            counts,
        };
        let mut output = rows;
        for row in &mut output {
            row.version = 31;
            row.values.push(Scalar::Null);
        }
        let mut candidate = Captured {
            generation: 31,
            rows: output,
            counts,
        };
        let chunk = first_chunk(
            &candidate,
            pending_backfill(&t, &source, &candidate).unwrap(),
        )
        .unwrap();
        assert_eq!(chunk.len(), 16);
        assert!(chunk
            .iter()
            .enumerate()
            .all(|(i, (row, _))| row.row == i as u64 + 1 && row.version == 31));
        for row in &mut candidate.rows[..16] {
            row.values[6] = Scalar::Text("a|eu|shop|one|".into());
            row.version = 32;
        }
        candidate.generation = 32;
        let remainder = first_chunk(
            &candidate,
            pending_backfill(&t, &source, &candidate).unwrap(),
        )
        .unwrap();
        assert_eq!(remainder.len(), 9);
        assert_eq!(remainder[0].0.row, 17);
        assert_eq!(remainder[8].0.row, 25);
    }

    #[test]
    fn full_pages_need_an_exact_cursor_and_terminal_confirmation() {
        let t = tenant();
        let mut rows: Vec<_> = (1..=u64::from(PAGE_ROWS))
            .map(|id| {
                let mut row = service(true);
                row.row = id;
                row.values[0] = Scalar::Text(format!("a|eu|shop|one|svc{id}"));
                row
            })
            .collect();
        let full = u64::from(PAGE_ROWS);
        let count = |_, active| Ok((9, if active { u16::from(PAGE_ROWS) } else { 0 }));
        let mut observations = Vec::new();
        let complete = check_coverage(&t, &ids(), count, |_, after| {
            observations.push(after);
            Ok(if after.is_none() {
                ProjectedPage {
                    generation: 9,
                    rows: rows.clone(),
                    next_after: Some(full),
                }
            } else {
                ProjectedPage {
                    generation: 9,
                    rows: vec![],
                    next_after: None,
                }
            })
        });
        assert_eq!(observations, [None, Some(full)]);
        assert_eq!(complete.unwrap().1.active, u16::from(PAGE_ROWS));
        assert!(check_coverage(&t, &ids(), count, |_, _| Ok(ProjectedPage {
            generation: 9,
            rows: rows.clone(),
            next_after: None,
        }))
        .is_err());
        rows.swap(0, 1);
        assert!(check_coverage(&t, &ids(), count, |_, _| Ok(ProjectedPage {
            generation: 9,
            rows: rows.clone(),
            next_after: Some(full),
        }))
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
