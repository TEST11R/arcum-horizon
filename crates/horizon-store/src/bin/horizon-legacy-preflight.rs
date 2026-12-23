//! Operator-only planning tool for a consistent offline Horizon v3.7 snapshot.
//! Use an approved SQLite backup or an already verified quiesced snapshot.
//! A bare file copy cannot prove inclusion of commits made to a WAL.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use horizon_core::catalogue::{Name, Rank};
use horizon_store::legacy_catalogue_review;
use rusqlite::{Connection, OpenFlags};
use std::{error::Error, ffi::OsString, path::Path};

const MAX_ROWS: u32 = 10_000;
const TABLES: [&str; 4] = ["workers", "applications", "leases", "jobs"];
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Debug, Default, PartialEq, Eq)]
struct Preview {
    workers: u32,
    eligible_for_new_enrollment_review: u32,
    suspended_or_revoked: u32,
    applications_not_imported: u32,
    leases_not_imported: u32,
    jobs_not_imported: u32,
}

fn preview(path: &Path) -> Result<Preview> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.pragma_update(None, "query_only", "ON")?;
    db.pragma_update(None, "trusted_schema", "OFF")?;
    let tx = db.transaction()?;
    for name in TABLES {
        let sql: String = tx.query_row(
            "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
            [name],
            |r| r.get(0),
        )?;
        if !sql
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("CREATE TABLE ")
        {
            return Err("expected an ordinary v3.7 table".into());
        }
    }
    let mut report = Preview::default();
    {
        let mut stmt =
            tx.prepare("SELECT id,rank,transport,status FROM main.workers LIMIT 10001")?;
        let mut rows = stmt.query([])?;
        let mut ids = std::collections::BTreeSet::new();
        while let Some(row) = rows.next()? {
            report.workers += 1;
            if report.workers > MAX_ROWS {
                return Err("worker preview limit exceeded".into());
            }
            let id: String = row.get(0)?;
            let rank: String = row.get(1)?;
            let transport: String = row.get(2)?;
            let status: String = row.get(3)?;
            let id = Name::parse(&id).map_err(|_| "invalid legacy worker identifier")?;
            Rank::parse(&rank).map_err(|_| "invalid legacy worker rank")?;
            if !ids.insert(id) || !matches!(transport.as_str(), "internal" | "dual") {
                return Err("duplicate worker identity or invalid transport".into());
            }
            match status.as_str() {
                "pending" | "claimed" | "active" => report.eligible_for_new_enrollment_review += 1,
                "suspended" | "revoked" => report.suspended_or_revoked += 1,
                _ => return Err("unknown legacy worker status".into()),
            }
        }
    }
    const QUERIES: [&str; 3] = [
        "SELECT count(*) FROM (SELECT 1 FROM main.applications LIMIT 10001)",
        "SELECT count(*) FROM (SELECT 1 FROM main.leases LIMIT 10001)",
        "SELECT count(*) FROM (SELECT 1 FROM main.jobs LIMIT 10001)",
    ];
    let mut counts = [0; 3];
    for (dst, sql) in counts.iter_mut().zip(QUERIES) {
        *dst = tx.query_row(sql, [], |r| r.get::<_, u32>(0))?;
        if *dst > MAX_ROWS {
            return Err("legacy table preview limit exceeded".into());
        }
    }
    [
        report.applications_not_imported,
        report.leases_not_imported,
        report.jobs_not_imported,
    ] = counts;
    tx.commit()?;
    Ok(report)
}

fn run(args: impl Iterator<Item = OsString>) -> Result<Preview> {
    let args: Vec<_> = args.take(3).collect();
    let [flag, path] = args.as_slice() else {
        return Err("usage: horizon-legacy-preflight --sqlite-copy PATH".into());
    };
    if flag != "--sqlite-copy" {
        return Err("explicit --sqlite-copy required".into());
    }
    preview(Path::new(path))
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).take(10).collect();
    if args
        .first()
        .is_some_and(|flag| flag == "--catalogue-review" || flag == "--catalogue-review-json")
    {
        match legacy_catalogue_review::run_preview(&args) {
            Ok(report) => println!("{report}"),
            Err(_) => {
                eprintln!("Horizon catalogue review refused: verify the offline copy and exact router/tenant scope.");
                std::process::exit(1);
            }
        }
        return;
    }
    match run(args.into_iter()) {
        Ok(r) => println!(
            "workers={} enrollment_review={} suspended_or_revoked={} applications_not_imported={} leases_not_imported={} jobs_not_imported={} ssdb_writes=0",
            r.workers, r.eligible_for_new_enrollment_review, r.suspended_or_revoked,
            r.applications_not_imported, r.leases_not_imported, r.jobs_not_imported
        ),
        Err(_) => {
            // Avoid echoing a database path, row, or malformed value.
            eprintln!("Horizon migration preview refused: select an intact offline v3.7 SQLite copy within preview limits.");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct Fixture(PathBuf);
    impl Fixture {
        fn new(worker: &str, jobs: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "horizon-legacy-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let f = Self(dir);
            let db = Connection::open(f.path()).unwrap();
            db.execute_batch(&format!(
                "CREATE TABLE workers(id TEXT PRIMARY KEY,rank TEXT,transport TEXT,status TEXT,token_hash TEXT);
                 CREATE TABLE applications(token_hash TEXT); CREATE TABLE leases(secret TEXT);
                 {jobs}
                 {worker}"
            )).unwrap();
            f
        }
        fn path(&self) -> PathBuf {
            self.0.join("copy.db")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn partitions_without_mutation_or_grants() {
        let f = Fixture::new(
            "INSERT INTO workers VALUES ('valid-1','Cargo','dual','active','never read');
             INSERT INTO workers VALUES ('valid-2','Custom','internal','revoked','never read');
             INSERT INTO applications VALUES ('never read'); INSERT INTO leases VALUES ('never read');",
            "CREATE TABLE jobs(result_json TEXT); INSERT INTO jobs VALUES ('never read');",
        );
        let before = fs::read(f.path()).unwrap();
        assert_eq!(
            preview(&f.path()).unwrap(),
            Preview {
                workers: 2,
                eligible_for_new_enrollment_review: 1,
                suspended_or_revoked: 1,
                applications_not_imported: 1,
                leases_not_imported: 1,
                jobs_not_imported: 1,
            }
        );
        assert_eq!(fs::read(f.path()).unwrap(), before);
    }
    #[test]
    fn rejects_a_view_instead_of_a_legacy_table() {
        let f = Fixture::new("", "CREATE VIEW jobs AS SELECT 1;");
        assert!(preview(&f.path()).is_err());
    }
    #[test]
    fn rejects_invalid_identity_rank_transport_and_state() {
        for sql in [
            "INSERT INTO workers VALUES ('a/b','Cargo','internal','active',NULL);",
            "INSERT INTO workers VALUES ('a','Unknown','internal','active',NULL);",
            "INSERT INTO workers VALUES ('a','Cargo','both','active',NULL);",
            "INSERT INTO workers VALUES ('a','Cargo','internal','ready',NULL);",
        ] {
            let f = Fixture::new(sql, "CREATE TABLE jobs(id TEXT);");
            assert!(preview(&f.path()).is_err());
        }
    }
    #[test]
    fn rejects_an_oversize_source() {
        let f = Fixture::new(
            "",
            "CREATE TABLE jobs(id INTEGER);
            WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<10001)
            INSERT INTO jobs SELECT x FROM seq;",
        );
        assert!(preview(&f.path()).is_err());
    }
    #[test]
    fn refuses_a_missing_db_without_creating_it() {
        let f = Fixture::new("", "CREATE TABLE jobs(id TEXT);");
        let missing = f.0.join("absent.db");
        assert!(preview(&missing).is_err());
        assert!(!missing.exists());
    }
    #[test]
    fn sqlite_snapshot_preserves_revocation_committed_in_wal() {
        let f = Fixture::new(
            "INSERT INTO workers VALUES ('seed-1','Cargo','internal','active',NULL);",
            "CREATE TABLE jobs(id TEXT);",
        );
        let writer = Connection::open(f.path()).unwrap();
        let mode: String = writer
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        writer
            .execute_batch("PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        writer
            .execute("UPDATE workers SET status='revoked' WHERE id='seed-1'", [])
            .unwrap();
        let wal = f.0.join("copy.db-wal");
        assert!(fs::metadata(wal).unwrap().len() > 32);

        // This deliberately incomplete synthetic copy looks valid but misses
        // the committed revocation. The preflight is not a provenance oracle.
        let stale = f.0.join("bare-copy.db");
        fs::copy(f.path(), &stale).unwrap();
        assert_eq!(
            preview(&stale).unwrap().eligible_for_new_enrollment_review,
            1
        );

        // SQLite itself materializes a transactionally consistent snapshot
        // while the source is still open and has committed WAL content.
        let checked = f.0.join("sqlite-snapshot.db");
        writer
            .execute("VACUUM main INTO ?1", [checked.to_str().unwrap()])
            .unwrap();
        let before = fs::read(&checked).unwrap();
        let report = preview(&checked).unwrap();
        assert_eq!(report.workers, 1);
        assert_eq!(report.eligible_for_new_enrollment_review, 0);
        assert_eq!(report.suspended_or_revoked, 1);
        assert_eq!(fs::read(&checked).unwrap(), before);
    }
}
