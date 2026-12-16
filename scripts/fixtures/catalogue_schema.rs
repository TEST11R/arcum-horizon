// Test-only child of the pinned GRID deploy module in a disposable archive.
// No Rack key or engine dependency crosses into the Horizon process.
use super::*;

fn inspect(dir: &Path, name: &str, expected: &[Column]) -> (u64, u64, Scope) {
    let app = load_app(dir, name).unwrap();
    let scope = app.data_scope(&load_engine(dir).unwrap()).unwrap();
    let key = secret_key(&app.dir(dir).join("flat.key")).unwrap();
    let table = app
        .tables
        .iter()
        .find(|t| t.name == "horizon-services")
        .unwrap();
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
    let keys: Vec<_> = (1..=17).map(|i| format!("a|eu|shop|one|svc{i}")).collect();
    let values = |i: usize| {
        vec![
            Value::Text(&keys[i]),
            Value::Integer(1),
            Value::Integer(2),
            Value::Bytes(b"sample"),
            Value::Integer(64),
            Value::Boolean(i != 16),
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
        row.push(Value::Text(if i == 16 { "-" } else { "a|eu|shop|one|" }));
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
