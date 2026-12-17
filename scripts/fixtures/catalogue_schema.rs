// Test-only child of the pinned GRID deploy module in a disposable archive.
// No Rack key or engine dependency crosses into the Horizon process.
use super::*;

fn inspect(dir: &Path, name: &str, expected: &[Column]) -> (u64, u64, Scope) {
    inspect_table(dir, name, "horizon-services", expected)
}

fn inspect_table(
    dir: &Path,
    name: &str,
    table_name: &str,
    expected: &[Column],
) -> (u64, u64, Scope) {
    let app = load_app(dir, name).unwrap();
    let scope = app.data_scope(&load_engine(dir).unwrap()).unwrap();
    let key = secret_key(&app.dir(dir).join("flat.key")).unwrap();
    let table = app.tables.iter().find(|t| t.name == table_name).unwrap();
    let opened = TableTransaction::open(&app.flat_dir(dir), scope, &key).unwrap();
    let (revision, columns) = opened.schema(nonzero(table.id).unwrap()).unwrap();
    assert_eq!(revision, table.revision);
    assert_eq!(columns.len(), table.columns as usize);
    assert_eq!(columns, expected, "{name}");
    (table.id, revision, scope)
}

#[test]
fn horizon_catalogue_physical_schema() {
    use ColumnType::{Boolean, Bytes, Integer, Text};
    let root = PathBuf::from(std::env::var_os("HZ_FIXTURE_DB").unwrap());
    let dir = root.as_path();
    let mut expected = [Text, Integer, Integer, Bytes, Integer, Boolean]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| Column {
            kind,
            nullable: false,
            unique: i == 0,
        })
        .collect::<Vec<_>>();
    let approval = [Text, Integer, Bytes, Boolean].map(|kind| Column {
        kind,
        nullable: false,
        unique: kind == Text,
    });
    inspect_table(dir, "approvals", "horizon-worker-approvals", &approval);
    let zone = [Text, Text, Text, Integer, Boolean]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| Column {
            kind,
            nullable: false,
            unique: i < 3,
        })
        .collect::<Vec<_>>();
    inspect_table(dir, "zones", "horizon-zones", &zone);
    let mut wrong_zone = zone.clone();
    wrong_zone[3].kind = Bytes;
    assert_eq!(zone.len(), wrong_zone.len());
    assert_ne!(zone, wrong_zone);
    inspect_table(dir, "zonesbad", "horizon-zones", &wrong_zone);
    inspect(dir, "auditcatalogue", &expected);
    let before = inspect(dir, "legacycopy", &expected);
    expected.push(Column {
        kind: Text,
        nullable: true,
        unique: false,
    });
    let current = inspect(dir, "backfillcatalogue", &expected);
    assert_eq!(before.0, current.0);
    assert!(before.1 < current.1);
    let restored = inspect(dir, "offlinecopy", &expected);
    assert_eq!((restored.0, restored.1), (current.0, current.1));
    for copy in [before, restored] {
        assert_eq!(copy.2.identity, current.2.identity);
        assert_eq!(copy.2.epoch.get(), current.2.epoch.get() + 1);
    }
    expected[6].kind = Integer;
    inspect(dir, "offlinealt", &expected);
}

// Storage semantics only. Synthetic values deliberately do not claim
// application decoding, signed client operations or release qualification.
#[test]
fn horizon_catalogue_interrupted_backfill() {
    use ssdb_storage::{TableError, Value};
    let temp = tempfile::tempdir().unwrap();
    let dir = &temp.path().join("db");
    init(dir).unwrap();
    let name = "sample";
    enroll(dir, name, Profile::Private).unwrap();
    let specs = ["!text", "integer", "integer", "bytes", "integer", "boolean"].map(String::from);
    let table = nonzero(create_table(dir, name, "horizon-services", &specs).unwrap()).unwrap();
    let app = load_app(dir, name).unwrap();
    let scope = app.data_scope(&load_engine(dir).unwrap()).unwrap();
    let key = secret_key(&app.dir(dir).join("flat.key")).unwrap();
    let open = || TableTransaction::open(app.flat_dir(dir), scope, &key).unwrap();
    let mut keys: Vec<_> = (1..=14).map(|i| format!("a|eu|shop|one|svc{i}")).collect();
    keys.extend(
        [
            "|publication|a|eu|shop|one|00000000000000000000000000000003",
            "|batch-revision|a|eu|shop|one",
            "|batch-revision|a|eu|shop|one|1",
        ]
        .map(String::from),
    );
    let values = |i: usize| {
        if i >= 14 {
            return vec![
                Value::Text(&keys[i]),
                Value::Integer(1),
                Value::Integer(0),
                Value::Bytes(&[1; 32]),
                Value::Integer(0),
                Value::Boolean(false),
            ];
        }
        vec![
            Value::Text(&keys[i]),
            Value::Integer(1),
            Value::Integer(2),
            Value::Bytes(b"\x0aGET /items"),
            Value::Integer(64),
            Value::Boolean(i < 13),
        ]
    };
    let id = |i: usize| nonzero(i as u64 + 1).unwrap();
    let mut tx = open();
    for i in 0..16 {
        tx.put(table, id(i), None, &values(i)).unwrap();
    }
    let first = tx.commit().unwrap();
    let mut tx = open();
    tx.put(table, id(16), None, &values(16)).unwrap();
    let baseline = tx.commit().unwrap();
    migrate_table(dir, name, "horizon-services", &["?text".into()]).unwrap();
    let tx = open();
    let schema = tx.schema(table).unwrap().0;
    let mut versions = Vec::new();
    for i in 0..17 {
        let row = tx.get(table, id(i)).unwrap().unwrap();
        assert!(baseline < row.version && row.version < schema);
        let mut expected = values(i);
        expected.push(Value::Null);
        assert_eq!(row.values, expected);
        versions.push(row.version);
    }
    drop(tx);
    let filled = |i| {
        let mut row = values(i);
        row.push(Value::Text(if i >= 13 { "-" } else { "a|eu|shop|one|" }));
        row
    };
    let mut stale = open();
    assert!(matches!(
        stale.put(table, id(0), Some(first), &filled(0)),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale);
    let mut tx = open();
    for (i, version) in versions.iter().take(16).enumerate() {
        tx.put(table, id(i), Some(*version), &filled(i)).unwrap();
    }
    let partial = tx.commit().unwrap();
    assert!(partial > schema);

    // An old pre-backfill version cannot authorize a second write after the
    // first batch committed. This is a deliberate negative storage test, not
    // a recovery retry policy for an uncertain client write.
    let mut stale_after_commit = open();
    assert!(matches!(
        stale_after_commit.put(table, id(0), Some(versions[0]), &filled(0)),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale_after_commit);

    // A sealed partial restore must remain partial under a different
    // epoch. Inspect it without using the old plan to mutate the copy.
    let archive = temp.path().join("partial.backup");
    backup(dir, name, &archive).unwrap();
    restore(dir, name, &archive, "recovered").unwrap();
    reconnect(dir, "recovered", "recovered").unwrap();
    let recovered = load_app(dir, "recovered").unwrap();
    let next = recovered.data_scope(&load_engine(dir).unwrap()).unwrap();
    assert_eq!(next.identity, scope.identity);
    assert_eq!(next.epoch.get(), scope.epoch.get() + 1);
    let restored_key = secret_key(&recovered.dir(dir).join("flat.key")).unwrap();
    let copy = TableTransaction::open(recovered.flat_dir(dir), next, &restored_key).unwrap();
    assert_eq!(copy.schema(table).unwrap().0, schema);
    let source = open();
    for i in 0..17 {
        let old = source.get(table, id(i)).unwrap().unwrap();
        let restored = copy.get(table, id(i)).unwrap().unwrap();
        assert_eq!(restored.version, old.version);
        assert_eq!(restored.values, old.values);
    }
    copy.verify_indexes(table).unwrap();
    drop(copy);
    drop(source);

    // Reopen the original and compare every row before
    // touching the one remaining NULL. Never resubmit the first batch.
    let mut tx = open();
    for i in 0..16 {
        let row = tx.get(table, id(i)).unwrap().unwrap();
        assert_eq!(row.values, filled(i));
        assert_eq!(row.version, partial);
    }
    let last = tx.get(table, id(16)).unwrap().unwrap();
    let mut expected = values(16);
    expected.push(Value::Null);
    assert_eq!(last.values, expected);
    assert_eq!(last.version, versions[16]);
    tx.put(table, id(16), Some(last.version), &filled(16))
        .unwrap();
    let complete = tx.commit().unwrap();
    let tx = open();
    for i in 0..17 {
        let row = tx.get(table, id(i)).unwrap().unwrap();
        assert_eq!(row.values, filled(i));
        assert_eq!(row.version, if i == 16 { complete } else { partial });
    }
    tx.verify_indexes(table).unwrap();
}

// Spawn only in this test binary. Never accept an existing database for
// mutation. Each interruption creates a distinct new disposable deployment.
fn run_exit_child(dir: &Path, phase: &str, code: i32) {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "deploy::catalogue_schema::catalogue_exit_child",
        ])
        .env("HZ_CHILD_DIR", dir)
        .env("HZ_CHILD_PHASE", phase)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(code), "child phase {phase}");
}

#[test]
#[ignore = "started only by horizon_catalogue_process_exit"]
fn catalogue_exit_child() {
    use ssdb_storage::{TableError, Value};
    let dir = PathBuf::from(std::env::var_os("HZ_CHILD_DIR").unwrap());
    let phase = std::env::var("HZ_CHILD_PHASE").unwrap();
    let name = "interrupted";
    let target = "horizon-services";
    if phase == "contender" {
        let app = load_app(&dir, name).unwrap();
        let scope = app.data_scope(&load_engine(&dir).unwrap()).unwrap();
        let key = secret_key(&app.dir(&dir).join("flat.key")).unwrap();
        assert!(matches!(
            TableTransaction::open(app.flat_dir(&dir), scope, &key),
            Err(TableError::Storage(ssdb_storage::Error::Busy))
        ));
        std::process::exit(71);
    }
    assert!(matches!(phase.as_str(), "staged" | "committed"));
    init(&dir).unwrap();
    enroll(&dir, name, Profile::Private).unwrap();
    let specs = ["!text", "integer", "integer", "bytes", "integer", "boolean"].map(String::from);
    let table = nonzero(create_table(&dir, name, target, &specs).unwrap()).unwrap();
    let app = load_app(&dir, name).unwrap();
    let scope = app.data_scope(&load_engine(&dir).unwrap()).unwrap();
    let key = secret_key(&app.dir(&dir).join("flat.key")).unwrap();
    let open = || TableTransaction::open(app.flat_dir(&dir), scope, &key).unwrap();
    let mut tx = open();
    let keys = ["a|eu|shop|one|current", "a|eu|shop|one|retired"];
    for (i, key) in keys.iter().enumerate() {
        tx.put(
            table,
            nonzero(i as u64 + 1).unwrap(),
            None,
            &[
                Value::Text(key),
                Value::Integer(1),
                Value::Integer(2),
                Value::Bytes(b"sample"),
                Value::Integer(64),
                Value::Boolean(i == 0),
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    migrate_table(&dir, name, target, &["?text".into()]).unwrap();
    let mut tx = open();
    for (i, marker) in ["a|eu|shop|one|", "-"].into_iter().enumerate() {
        let id = nonzero(i as u64 + 1).unwrap();
        let row = tx.get(table, id).unwrap().unwrap();
        assert_eq!(row.values[6], Value::Null);
        let version = row.version;
        let values = [
            Value::Text(keys[i]),
            Value::Integer(1),
            Value::Integer(2),
            Value::Bytes(b"sample"),
            Value::Integer(64),
            Value::Boolean(i == 0),
            Value::Text(marker),
        ];
        tx.put(table, id, Some(version), &values).unwrap();
    }
    run_exit_child(&dir, "contender", 71);
    if phase == "committed" {
        tx.commit().unwrap();
    }
    // Same exit status either way. Skip destructors, disclose no commit
    // generation to the observer, and never replay a mutation.
    std::process::exit(72);
}

#[test]
fn horizon_catalogue_process_exit() {
    use ssdb_storage::Value;
    for phase in ["staged", "committed"] {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("db");
        run_exit_child(&dir, phase, 72);
        let app = load_app(&dir, "interrupted").unwrap();
        let scope = app.data_scope(&load_engine(&dir).unwrap()).unwrap();
        let key = secret_key(&app.dir(&dir).join("flat.key")).unwrap();
        let tx = TableTransaction::open(app.flat_dir(&dir), scope, &key).unwrap();
        let binding = app
            .tables
            .iter()
            .find(|t| t.name == "horizon-services")
            .unwrap();
        let table = nonzero(binding.id).unwrap();
        let revision = tx.schema(table).unwrap().0;
        assert_eq!(revision, binding.revision);
        for (i, marker) in ["a|eu|shop|one|", "-"].into_iter().enumerate() {
            let row = tx
                .get(table, nonzero(i as u64 + 1).unwrap())
                .unwrap()
                .unwrap();
            let key = ["a|eu|shop|one|current", "a|eu|shop|one|retired"][i];
            assert_eq!(
                &row.values[..6],
                &[
                    Value::Text(key),
                    Value::Integer(1),
                    Value::Integer(2),
                    Value::Bytes(b"sample"),
                    Value::Integer(64),
                    Value::Boolean(i == 0)
                ]
            );
            if phase == "staged" {
                assert_eq!(row.values[6], Value::Null);
                assert!(row.version < revision);
            } else {
                assert_eq!(row.values[6], Value::Text(marker));
                assert_eq!(row.version, tx.generation());
                assert!(row.version > revision);
            }
        }
        tx.verify_indexes(table).unwrap();
    }
}

#[test]
fn horizon_worker_approval_recovery() {
    use ssdb_storage::{TableError, Value};
    let temp = tempfile::tempdir().unwrap();
    let dir = &temp.path().join("db");
    init(dir).unwrap();
    enroll(dir, "approvals", Profile::Private).unwrap();
    let table = nonzero(
        create_table(
            dir,
            "approvals",
            "horizon-worker-approvals",
            &["!text", "integer", "bytes", "boolean"].map(String::from),
        )
        .unwrap(),
    )
    .unwrap();
    let app = load_app(dir, "approvals").unwrap();
    let scope = app.data_scope(&load_engine(dir).unwrap()).unwrap();
    let key = secret_key(&app.dir(dir).join("flat.key")).unwrap();
    let open = || TableTransaction::open(app.flat_dir(dir), scope, &key).unwrap();
    let row = NonZeroU64::MIN;
    let identity = Value::Text("a|eu|shop|one|w|Request / response|items");
    let active = [
        identity,
        Value::Integer(1),
        Value::Bytes(&[1; 32]),
        Value::Boolean(false),
    ];
    let mut tx = open();
    tx.put(table, row, None, &active).unwrap();
    let first = tx.commit().unwrap();
    let mut duplicate = open();
    assert!(matches!(
        duplicate.put(table, nonzero(2).unwrap(), None, &active),
        Err(TableError::Unique)
    ));
    drop(duplicate);
    let mut revoked = active;
    revoked[3] = Value::Boolean(true);
    let mut tx = open();
    tx.put(table, row, Some(first), &revoked).unwrap();
    let second = tx.commit().unwrap();
    let mut stale = open();
    assert!(matches!(
        stale.put(table, row, Some(first), &active),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale);
    let mut tx = open();
    let observed = tx.get(table, row).unwrap().unwrap();
    assert_eq!(observed.version, second);
    assert_eq!(observed.values, revoked);
    let next = [
        identity,
        Value::Integer(2),
        Value::Bytes(&[2; 32]),
        Value::Boolean(false),
    ];
    tx.put(table, row, Some(second), &next).unwrap();
    let third = tx.commit().unwrap();
    let tx = open();
    let observed = tx.get(table, row).unwrap().unwrap();
    assert_eq!(observed.version, third);
    assert_eq!(observed.values, next);
    drop(tx);
    // Same-table assignment and revocation at native transaction
    // boundaries. A stale capacity change must leave no extra receipt.
    let worker = nonzero(5).unwrap();
    let mut bytes = [0u8; 73];
    bytes[..32].fill(7);
    let initial = [
        Value::Text("|worker|a|eu|w"),
        Value::Integer(0),
        Value::Bytes(&bytes),
        Value::Boolean(false),
    ];
    let mut tx = open();
    tx.put(table, worker, None, &initial).unwrap();
    let enrolled = tx.commit().unwrap();
    let mut pulse = bytes;
    pulse[32..40].copy_from_slice(&100u64.to_be_bytes());
    pulse[40] = 25;
    pulse[41..].fill(8);
    let live = [
        initial[0],
        Value::Integer(1),
        Value::Bytes(&pulse),
        Value::Boolean(false),
    ];
    let mut tx = open();
    tx.put(table, worker, Some(enrolled), &live).unwrap();
    let reported = tx.commit().unwrap();
    let capacity = nonzero(2).unwrap();
    let receipt = nonzero(3).unwrap();
    let mut slot = [1; 72];
    slot[32..64].fill(2);
    slot[64..].copy_from_slice(&200_i64.to_be_bytes());
    let occupied = [
        Value::Text("|capacity|a|eu|w"),
        Value::Integer(1),
        Value::Bytes(&slot),
        Value::Boolean(false),
    ];
    let recorded = [
        Value::Text("|lease|a|eu|w|one"),
        Value::Integer(200),
        Value::Bytes(&[1; 32]),
        Value::Boolean(false),
    ];
    let mut tx = open();
    tx.put(table, row, Some(third), &next).unwrap();
    tx.put(table, capacity, None, &occupied).unwrap();
    tx.put(table, receipt, None, &recorded).unwrap();
    tx.put(table, worker, Some(reported), &live).unwrap();
    let assigned = tx.commit().unwrap();
    let mut tx = open();
    for (id, values) in [(capacity, occupied), (receipt, recorded), (worker, live)] {
        let stored = tx.get(table, id).unwrap().unwrap();
        assert_eq!(stored.version, assigned);
        assert_eq!(stored.values, values);
    }
    // An approval withdrawal wins over a candidate assignment that observed
    // the older row version. Its staged capacity and receipt must not persist.
    let mut withdrawn = next;
    withdrawn[3] = Value::Boolean(true);
    tx.put(table, row, Some(assigned), &withdrawn).unwrap();
    let withdrawal = tx.commit().unwrap();
    let extra_before_revoke = nonzero(6).unwrap();
    let mut other_before_revoke = recorded;
    other_before_revoke[0] = Value::Text("|lease|a|eu|w|before-revoke");
    let mut losing = open();
    losing
        .put(table, capacity, Some(assigned), &occupied)
        .unwrap();
    losing
        .put(table, extra_before_revoke, None, &other_before_revoke)
        .unwrap();
    assert!(matches!(
        losing.put(table, row, Some(assigned), &next),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(losing);
    let mut tx = open();
    let observed = tx.get(table, row).unwrap().unwrap();
    assert_eq!(observed.version, withdrawal);
    assert_eq!(observed.values, withdrawn);
    assert_eq!(tx.get(table, capacity).unwrap().unwrap().version, assigned);
    assert!(tx.get(table, extra_before_revoke).unwrap().is_none());
    let mut empty = occupied;
    empty[1] = Value::Integer(2);
    empty[2] = Value::Bytes(&[]);
    let mut cancelled = recorded;
    cancelled[3] = Value::Boolean(true);
    tx.put(table, capacity, Some(assigned), &empty).unwrap();
    tx.put(table, receipt, Some(assigned), &cancelled).unwrap();
    let freed = tx.commit().unwrap();
    let mut stale = open();
    let extra = nonzero(4).unwrap();
    let mut other = recorded;
    other[0] = Value::Text("|lease|a|eu|w|two");
    stale.put(table, extra, None, &other).unwrap();
    assert!(matches!(
        stale.put(table, capacity, Some(assigned), &occupied),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale);
    let tx = open();
    assert!(tx.get(table, extra).unwrap().is_none());
    for (id, values) in [(capacity, empty), (receipt, cancelled)] {
        let stored = tx.get(table, id).unwrap().unwrap();
        assert_eq!(stored.version, freed);
        assert_eq!(stored.values, values);
    }
    drop(tx);
    // A newer signed heartbeat invalidates the worker version retained by a
    // prospective assignment. Staged changes are discarded on the conflict.
    let mut later_pulse = pulse;
    later_pulse[32..40].copy_from_slice(&101u64.to_be_bytes());
    later_pulse[40] = 26;
    later_pulse[41..].fill(9);
    let newer = [
        initial[0],
        Value::Integer(2),
        Value::Bytes(&later_pulse),
        Value::Boolean(false),
    ];
    let mut tx = open();
    tx.put(table, worker, Some(assigned), &newer).unwrap();
    let newer_version = tx.commit().unwrap();
    let mut stale_heartbeat = open();
    stale_heartbeat
        .put(table, capacity, Some(freed), &occupied)
        .unwrap();
    stale_heartbeat.put(table, extra, None, &other).unwrap();
    assert!(matches!(
        stale_heartbeat.put(table, worker, Some(assigned), &live),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale_heartbeat);
    let tx = open();
    assert_eq!(tx.get(table, worker).unwrap().unwrap().values, newer);
    assert_eq!(tx.get(table, capacity).unwrap().unwrap().version, freed);
    assert!(tx.get(table, extra).unwrap().is_none());
    drop(tx);
    let mut tx = open();
    let mut retired = newer;
    retired[3] = Value::Boolean(true);
    tx.put(table, worker, Some(newer_version), &retired)
        .unwrap();
    let retirement = tx.commit().unwrap();
    let mut stale = open();
    stale.put(table, capacity, Some(freed), &occupied).unwrap();
    stale.put(table, extra, None, &other).unwrap();
    assert!(matches!(
        stale.put(table, worker, Some(assigned), &live),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale);
    let tx = open();
    let current = tx.get(table, worker).unwrap().unwrap();
    assert_eq!(current.values, retired);
    assert_eq!(current.version, retirement);
    assert_eq!(tx.get(table, capacity).unwrap().unwrap().values, empty);
    assert!(tx.get(table, extra).unwrap().is_none());
    tx.verify_indexes(table).unwrap();
    drop(tx);
    // An unreported enrolled worker can be retired and its tombstone read
    // after reopen. A stale heartbeat cannot resurrect the retired row.
    let quiet = nonzero(7).unwrap();
    let quiet_identity = [4u8; 73];
    let mut quiet_bytes = quiet_identity;
    quiet_bytes[32..].fill(0);
    let quiet_row = [
        Value::Text("|worker|a|eu|quiet"),
        Value::Integer(0),
        Value::Bytes(&quiet_bytes),
        Value::Boolean(false),
    ];
    let mut tx = open();
    tx.put(table, quiet, None, &quiet_row).unwrap();
    let enrolled_quiet = tx.commit().unwrap();
    let mut retired_quiet = quiet_row;
    retired_quiet[3] = Value::Boolean(true);
    let mut tx = open();
    tx.put(table, quiet, Some(enrolled_quiet), &retired_quiet)
        .unwrap();
    let retired_version = tx.commit().unwrap();
    let tx = open();
    let observed = tx.get(table, quiet).unwrap().unwrap();
    assert_eq!(observed.version, retired_version);
    assert_eq!(observed.values, retired_quiet);
    drop(tx);
    let mut stale_pulse = quiet_bytes;
    stale_pulse[32..40].copy_from_slice(&100u64.to_be_bytes());
    stale_pulse[40] = 25;
    stale_pulse[41..].fill(8);
    let stale_report = [
        quiet_row[0],
        Value::Integer(1),
        Value::Bytes(&stale_pulse),
        Value::Boolean(false),
    ];
    let mut stale = open();
    assert!(matches!(
        stale.put(table, quiet, Some(enrolled_quiet), &stale_report),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale);
    let tx = open();
    assert_eq!(tx.get(table, quiet).unwrap().unwrap().values, retired_quiet);
    tx.verify_indexes(table).unwrap();
    drop(tx);
    // Retired identities remain reserved even when a different row is offered.
    let replacement = nonzero(8).unwrap();
    let mut duplicate = open();
    assert!(matches!(
        duplicate.put(table, replacement, None, &quiet_row),
        Err(TableError::Unique)
    ));
    drop(duplicate);
    let tx = open();
    assert!(tx.get(table, replacement).unwrap().is_none());
    assert_eq!(tx.get(table, quiet).unwrap().unwrap().values, retired_quiet);
    tx.verify_indexes(table).unwrap();
    drop(tx);
    // Identically named workers in different tenant/zone scopes use distinct
    // native keys. The original tombstone stays reserved and unchanged.
    let mut other_tenant = quiet_row;
    other_tenant[0] = Value::Text("|worker|b|eu|quiet");
    let mut other_zone = quiet_row;
    other_zone[0] = Value::Text("|worker|a|us|quiet");
    let zone_row = nonzero(9).unwrap();
    let mut tx = open();
    tx.put(table, replacement, None, &other_tenant).unwrap();
    tx.put(table, zone_row, None, &other_zone).unwrap();
    let scoped_generation = tx.commit().unwrap();
    let tx = open();
    assert_eq!(
        tx.get(table, replacement).unwrap().unwrap().values,
        other_tenant
    );
    assert_eq!(tx.get(table, zone_row).unwrap().unwrap().values, other_zone);
    assert_eq!(
        tx.get(table, replacement).unwrap().unwrap().version,
        scoped_generation
    );
    assert_eq!(tx.get(table, quiet).unwrap().unwrap().values, retired_quiet);
    tx.verify_indexes(table).unwrap();
}
