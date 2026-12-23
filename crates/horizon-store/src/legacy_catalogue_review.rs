//! Read-only mapping from a v3.7 service catalogue into proposed Rust records.
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
use crate::Manifest;
use horizon_core::{
    advisory::OperationName,
    catalogue::{AppKey, Name, Protocol, ServiceKey, ZoneKey},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;

const ENTRY_MAX: usize = 128;
const SOURCE_OP_MAX: usize = 64;
const NATIVE_OP_MAX: usize = 16;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    service_id: String,
    kind: String,
    operations: Vec<String>,
    write_operations: Vec<String>,
    max_payload_bytes: u32,
    state: String,
    remote_anp_enabled: bool,
    agp_enabled: bool,
}

#[derive(Debug)]
pub struct Candidate {
    key: ServiceKey,
    manifest: Manifest,
}

impl Candidate {
    pub fn key(&self) -> &ServiceKey {
        &self.key
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}

/// Metadata for review only. Neither the digest nor a candidate permits
/// registration, writes, activation, or reuse of former credentials.
pub struct ReviewedCatalogue {
    report: Review,
    fingerprint: [u8; 32],
}

/// A size check only. It does not authorize or prove destination state.
#[derive(Debug, Eq, PartialEq)]
pub enum FencedCapacity {
    Empty,
    FitsOneByCount,
    ExceedsOne,
}
fn fenced_capacity(count: usize) -> FencedCapacity {
    match count {
        0 => FencedCapacity::Empty,
        n if n <= crate::publication::MAX_FENCED_PUBLICATIONS => FencedCapacity::FitsOneByCount,
        _ => FencedCapacity::ExceedsOne,
    }
}

impl ReviewedCatalogue {
    pub fn inspect(path: &Path, router: &Name, scope: &AppKey) -> Result<Self> {
        let (report, fingerprint) = review(path, router, scope)?;
        Ok(Self {
            report,
            fingerprint,
        })
    }

    pub fn fenced_capacity(&self) -> FencedCapacity {
        fenced_capacity(self.report.candidates.len())
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
    pub fn source_revision(&self) -> i64 {
        self.report.source_revision
    }

    /// Compare against a separately recorded review checksum. Callers still
    /// need a fresh publication revision, time window, signature and grant.
    pub fn candidates(&self, expected: [u8; 32]) -> Result<&[Candidate]> {
        if expected != self.fingerprint {
            return Err("review snapshot or target changed".into());
        }
        Ok(&self.report.candidates)
    }
}

#[derive(Debug)]
struct Review {
    source_revision: i64,
    candidates: Vec<Candidate>,
    write_operations_excluded: usize,
    write_only_services: usize,
    over_native_limit: usize,
}

fn operations(names: Vec<String>, require_some: bool) -> Result<BTreeSet<OperationName>> {
    if names.len() > SOURCE_OP_MAX || require_some && names.is_empty() {
        return Err("invalid legacy operation count".into());
    }
    let mut out = BTreeSet::new();
    for name in names {
        if !out.insert(OperationName::parse(&name).ok_or("invalid legacy operation")?) {
            return Err("duplicate legacy operation".into());
        }
    }
    Ok(out)
}

fn translate(source_revision: i64, entries: Vec<Entry>, scope: &AppKey) -> Result<Review> {
    if source_revision <= 0 || entries.len() > ENTRY_MAX {
        return Err("invalid legacy catalogue revision or size".into());
    }
    let mut seen = BTreeSet::new();
    let mut result = Review {
        source_revision,
        candidates: Vec::new(),
        write_operations_excluded: 0,
        write_only_services: 0,
        over_native_limit: 0,
    };
    for entry in entries {
        let id = Name::parse(&entry.service_id).map_err(|_| "invalid service name")?;
        if !entry
            .service_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            || entry.service_id.len() > 96
            || entry.service_id.contains(':')
            || !seen.insert(id.clone())
            || entry.state != "LOCAL_ONLY"
            || entry.remote_anp_enabled
            || entry.agp_enabled
            || !(64..=65_536).contains(&entry.max_payload_bytes)
        {
            return Err("unsupported or duplicate legacy service".into());
        }
        let protocol = match entry.kind.as_str() {
            "http" => Protocol::Http,
            "mcp" => Protocol::Mcp,
            "custom" => Protocol::Custom,
            _ => return Err("unsupported legacy protocol".into()),
        };
        let all = operations(entry.operations, true)?;
        let writes = operations(entry.write_operations, false)?;
        if !writes.is_subset(&all) {
            return Err("legacy writes are not part of operation list".into());
        }
        result.write_operations_excluded += writes.len();
        let read_only: BTreeSet<_> = all.difference(&writes).cloned().collect();
        if read_only.is_empty() {
            result.write_only_services += 1;
            continue;
        }
        if read_only.len() > NATIVE_OP_MAX {
            result.over_native_limit += 1;
            continue; // Never truncate or invent a valid-looking partial manifest.
        }
        result.candidates.push(Candidate {
            key: ServiceKey {
                app: scope.clone(),
                service: id,
            },
            manifest: Manifest {
                protocol,
                operations: read_only,
                max_payload_bytes: entry.max_payload_bytes,
            },
        });
    }
    Ok(result)
}

// A comparison checksum, never a signature or an approval. Cover exact
// accepted input bytes, including operations intentionally excluded.
fn snapshot_digest(router: &Name, scope: &AppKey, revision: i64, entries_json: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"ARCUM-HORIZON-LEGACY-CATALOGUE-REVIEW-V1");
    for value in [
        router,
        &scope.zone.tenant,
        &scope.zone.zone,
        &scope.app,
        &scope.deployment,
    ] {
        let bytes = value.as_str().as_bytes();
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    digest.update(revision.to_be_bytes());
    digest.update((entries_json.len() as u64).to_be_bytes());
    digest.update(entries_json.as_bytes());
    digest.finalize().into()
}

fn digest_hex(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in digest {
        write!(hex, "{byte:02x}").expect("String writes cannot fail");
    }
    hex
}

fn review(path: &Path, router: &Name, scope: &AppKey) -> Result<(Review, [u8; 32])> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.pragma_update(None, "query_only", "ON")?;
    db.pragma_update(None, "trusted_schema", "OFF")?;
    let tx = db.transaction()?;
    for table in ["rm_service_catalogues", "rm_apps"] {
        let sql: String = tx.query_row(
            "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
            [table],
            |r| r.get(0),
        )?;
        if !sql
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("CREATE TABLE ")
        {
            return Err("not an ordinary legacy table".into());
        }
    }
    for unique in [
        "SELECT count(*) FROM (SELECT 1 FROM main.rm_apps WHERE id=?1 LIMIT 2)",
        "SELECT count(*) FROM (SELECT 1 FROM main.rm_service_catalogues WHERE app_router_id=?1 LIMIT 2)",
    ] {
        if tx.query_row(unique, [router.as_str()], |row| row.get::<_, u8>(0))? != 1 {
            return Err("legacy router or catalogue identity is missing or ambiguous".into());
        }
    }
    let tenant = scope.zone.tenant.as_str();
    let (revision, json): (i64, String) = tx.query_row(
        "SELECT c.revision, c.entries_json FROM main.rm_service_catalogues c
         JOIN main.rm_apps a ON a.id=c.app_router_id
         WHERE c.app_router_id=?1 AND c.tenant_id=?2 AND a.namespace=?2
         AND a.status='approved' AND length(CAST(c.entries_json AS BLOB))<=4000000",
        [router.as_str(), tenant],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let out = translate(revision, serde_json::from_str(&json)?, scope)?;
    tx.commit()?;
    Ok((out, snapshot_digest(router, scope, revision, &json)))
}

pub fn run_preview(args: &[OsString]) -> Result<String> {
    let [flag, path, router, tenant, zone, app, deployment, tail @ ..] = args else {
        return Err("expected an offline copy and explicit router and target scope".into());
    };
    let json_export = flag == "--catalogue-review-json";
    if flag != "--catalogue-review" && !json_export {
        return Err("expected --catalogue-review or --catalogue-review-json".into());
    }
    let read_name = |s: &OsString| {
        s.to_str()
            .and_then(|s| Name::parse(s).ok())
            .ok_or("invalid catalogue scope")
    };
    let router = read_name(router)?;
    let scope = AppKey {
        zone: ZoneKey {
            tenant: read_name(tenant)?,
            zone: read_name(zone)?,
        },
        app: read_name(app)?,
        deployment: read_name(deployment)?,
    };
    let expected = match tail {
        [] => None,
        [flag, digest] if flag == "--expect-digest" => {
            let digest = digest.to_str().ok_or("invalid comparison checksum")?;
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid comparison checksum".into());
            }
            Some(digest)
        }
        _ => return Err("invalid comparison arguments".into()),
    };
    let (report, fingerprint) = review(Path::new(path), &router, &scope)?;
    let fingerprint = digest_hex(fingerprint);
    if expected.is_some_and(|wanted| wanted != fingerprint) {
        return Err("review snapshot or target changed".into());
    }
    let reads: usize = report
        .candidates
        .iter()
        .map(|item| item.manifest.operations.len())
        .sum();
    debug_assert!(report.candidates.iter().all(|item| item.key.app == scope));
    let capacity = match fenced_capacity(report.candidates.len()) {
        FencedCapacity::Empty => "empty",
        FencedCapacity::FitsOneByCount => "fits_by_count",
        FencedCapacity::ExceedsOne => "requires_rollout_plan",
    };
    if json_export {
        // Use only typed filtered candidates from this same reviewed snapshot.
        // The export is a human review artifact, not a native publication.
        let mut reviewed = report.candidates.iter().collect::<Vec<_>>();
        reviewed.sort_by(|a, b| a.key.service.cmp(&b.key.service));
        let services = reviewed
            .into_iter()
            .map(|item| {
                let protocol = match item.manifest.protocol {
                    Protocol::Http => "http",
                    Protocol::Mcp => "mcp",
                    Protocol::Custom => "custom",
                };
                serde_json::json!({
                    "service_id": item.key.service.as_str(),
                    "protocol": protocol,
                    "max_payload_bytes": item.manifest.max_payload_bytes,
                    "candidate_read_operations": item.manifest.operations.iter().map(OperationName::as_str).collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        return Ok(serde_json::to_string(&serde_json::json!({
            "format": "horizon.catalogue-review.v1",
            "review_only": true,
            "checksum_purpose": "comparison_only_not_provenance_or_authority",
            "review_digest": fingerprint,
            "source_router": router.as_str(),
            "legacy_revision": report.source_revision,
            "destination": {
                "tenant": scope.zone.tenant.as_str(),
                "zone": scope.zone.zone.as_str(),
                "app": scope.app.as_str(),
                "deployment": scope.deployment.as_str()
            },
            "candidate_services": services,
            "candidate_read_operation_count": reads,
            "excluded_write_operations": report.write_operations_excluded,
            "write_only_services": report.write_only_services,
            "over_native_limit": report.over_native_limit,
            "fenced_capacity": capacity,
            "requires_fresh_publication": true,
            "ssdb_writes": 0
        }))?);
    }
    Ok(format!("legacy_revision={} candidate_services={} candidate_read_operations={} excluded_write_operations={} write_only_services={} over_native_limit={} requires_fresh_publication=true ssdb_writes=0 fenced_capacity={capacity} review_digest={fingerprint}",
        report.source_revision, report.candidates.len(), reads, report.write_operations_excluded,
        report.write_only_services, report.over_native_limit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn scope(tenant: &str) -> AppKey {
        let n = |s| Name::parse(s).unwrap();
        AppKey {
            zone: ZoneKey {
                tenant: n(tenant),
                zone: n("zone"),
            },
            app: n("app"),
            deployment: n("lab"),
        }
    }
    fn value(id: &str, ops: &[&str], writes: &[&str]) -> serde_json::Value {
        json!({"serviceId":id,"kind":"http","operations":ops,"writeOperations":writes,
          "maxPayloadBytes":4096,"state":"LOCAL_ONLY","remoteAnpEnabled":false,"agpEnabled":false})
    }
    fn entry(value: serde_json::Value) -> Entry {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn maps_exact_read_manifest_and_keeps_writes_out() {
        let target = scope("tenant-a");
        let rows = translate(
            8,
            vec![entry(value("catalogue", &["list", "change"], &["change"]))],
            &target,
        )
        .unwrap();
        assert_eq!(rows.candidates[0].key.app, target);
        assert_eq!(rows.candidates[0].key.service.as_str(), "catalogue");
        assert_eq!(
            rows.candidates[0]
                .manifest
                .operations
                .iter()
                .map(OperationName::as_str)
                .collect::<Vec<_>>(),
            vec!["list"]
        );
        assert_eq!(rows.write_operations_excluded, 1);
    }
    #[test]
    fn does_not_truncate_large_catalogues_or_promote_write_only_services() {
        let ops = (0..17).map(|i| format!("read-{i}")).collect::<Vec<_>>();
        let names = ops.iter().map(String::as_str).collect::<Vec<_>>();
        let rows = translate(
            1,
            vec![
                entry(value("large", &names, &[])),
                entry(value("write-only", &["write"], &["write"])),
            ],
            &scope("owner"),
        )
        .unwrap();
        assert!(rows.candidates.is_empty());
        assert_eq!((rows.over_native_limit, rows.write_only_services), (1, 1));
    }
    #[test]
    fn rejects_unsupported_flags_duplicates_and_unknown_shapes() {
        let mut remote = value("native", &["list"], &[]);
        remote["remoteAnpEnabled"] = json!(true);
        assert!(translate(1, vec![entry(remote)], &scope("owner")).is_err());
        let same = value("same", &["list"], &[]);
        assert!(translate(1, vec![entry(same.clone()), entry(same)], &scope("owner")).is_err());
        let mut unknown = value("native", &["list"], &[]);
        unknown["extra"] = json!("hidden");
        assert!(serde_json::from_value::<Entry>(unknown).is_err());
    }
    #[test]
    fn exact_tenant_and_legacy_revocation_are_checked_at_the_source() {
        let dir =
            std::env::temp_dir().join(format!("horizon-review-fixture-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        struct Clean(std::path::PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _clean = Clean(dir.clone());
        let path = dir.join("copy.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE rm_apps(id TEXT PRIMARY KEY, namespace TEXT,status TEXT);
            CREATE TABLE rm_service_catalogues(app_router_id TEXT PRIMARY KEY, tenant_id TEXT,
              revision INTEGER, entries_json TEXT);
            INSERT INTO rm_apps VALUES('router','tenant-a','approved');",
        )
        .unwrap();
        let encoded = json!([value("visible", &["list"], &[])]).to_string();
        db.execute(
            "INSERT INTO rm_service_catalogues VALUES('router','tenant-a',1,?1)",
            [encoded],
        )
        .unwrap();
        let router = Name::parse("router").unwrap();
        let same = scope("tenant-a");
        assert_eq!(review(&path, &router, &same).unwrap().0.candidates.len(), 1);
        assert!(review(&path, &router, &scope("tenant-b")).is_err());
        let args = |tenant: &str| {
            [
                "--catalogue-review-json",
                path.to_str().unwrap(),
                "router",
                tenant,
                "zone",
                "app",
                "lab",
            ]
            .map(OsString::from)
            .to_vec()
        };
        let output = run_preview(&args("tenant-a")).unwrap();
        assert_eq!(output, run_preview(&args("tenant-a")).unwrap());
        let document: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(document["format"], "horizon.catalogue-review.v1");
        assert_eq!(document["destination"]["tenant"], "tenant-a");
        assert_eq!(document["legacy_revision"], 1);
        assert_eq!(
            document["candidate_services"][0]["candidate_read_operations"],
            json!(["list"])
        );
        assert!(run_preview(&args("tenant-b")).is_err());
        let expected = document["review_digest"].as_str().unwrap();
        let mut pinned = args("tenant-a");
        pinned.extend(["--expect-digest", expected].map(OsString::from));
        assert_eq!(run_preview(&pinned).unwrap(), output);
        // Different read operation at the same revision and count must be visible
        // to the reviewer, while excluded names remain absent.
        let replacement = json!([value(
            "visible",
            &["inspect", "excluded-write"],
            &["excluded-write"]
        )])
        .to_string();
        db.execute(
            "UPDATE rm_service_catalogues SET entries_json=?1",
            [replacement],
        )
        .unwrap();
        assert!(run_preview(&pinned).is_err());
        let changed = run_preview(&args("tenant-a")).unwrap();
        let next: serde_json::Value = serde_json::from_str(&changed).unwrap();
        assert_ne!(document["review_digest"], next["review_digest"]);
        assert_eq!(
            next["candidate_read_operation_count"],
            document["candidate_read_operation_count"]
        );
        assert_eq!(
            next["candidate_services"][0]["candidate_read_operations"],
            json!(["inspect"])
        );
        assert_eq!(next["excluded_write_operations"], 1);
        assert!(!changed.contains("excluded-write"));
        assert!(!changed.contains("entries_json"));
        db.execute("UPDATE rm_apps SET status='revoked' WHERE id='router'", [])
            .unwrap();
        assert!(review(&path, &router, &same).is_err());
        assert!(run_preview(&args("tenant-a")).is_err());
        // Even an apparently valid approved row must not mask a duplicate
        // identity in a manually copied or malformed legacy schema.
        db.execute_batch(
            "ALTER TABLE rm_apps RENAME TO saved_apps;
            CREATE TABLE rm_apps(id TEXT,namespace TEXT,status TEXT);
            INSERT INTO rm_apps SELECT * FROM saved_apps;
            INSERT INTO rm_apps VALUES('router','tenant-a','approved');",
        )
        .unwrap();
        assert!(review(&path, &router, &same).is_err());
    }
    #[test]
    fn comparison_checksum_binds_source_revision_bytes_and_destination() {
        let router = Name::parse("router").unwrap();
        let target = scope("tenant-a");
        let original = snapshot_digest(&router, &target, 7, "[]");
        assert_eq!(original, snapshot_digest(&router, &target, 7, "[]"));
        assert_ne!(original, snapshot_digest(&router, &target, 8, "[]"));
        assert_ne!(original, snapshot_digest(&router, &target, 7, "[ ]"));
        let mut other = target.clone();
        other.deployment = Name::parse("other").unwrap();
        assert_ne!(original, snapshot_digest(&router, &other, 7, "[]"));
        assert_ne!(
            original,
            snapshot_digest(&Name::parse("other").unwrap(), &target, 7, "[]")
        );
    }
    #[test]
    fn native_fenced_limit_never_truncates_a_legacy_plan() {
        let limit = crate::publication::MAX_FENCED_PUBLICATIONS;
        for (n, expected) in [
            (0, FencedCapacity::Empty),
            (limit, FencedCapacity::FitsOneByCount),
            (limit + 1, FencedCapacity::ExceedsOne),
        ] {
            let entries = (0..n)
                .map(|i| entry(value(&format!("service-{i}"), &["list"], &[])))
                .collect();
            let report = translate(1, entries, &scope("owner")).unwrap();
            assert_eq!(report.candidates.len(), n);
            assert_eq!(fenced_capacity(report.candidates.len()), expected);
        }
    }
}
