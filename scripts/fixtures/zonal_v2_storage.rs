// Native storage test, included only inside a verified disposable GRID archive.
use super::*;

#[test]
fn zonal_v2_retirement_survives_reopen_and_reserves_all_identities() {
    use ssdb_storage::{TableError, Value};
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("db");
    init(&db).unwrap();
    let name = "zones";
    enroll(&db, name, Profile::Private).unwrap();
    let specs = ["!text", "!text", "!text", "integer", "boolean"].map(String::from);
    let table = nonzero(create_table(&db, name, "horizon-zones", &specs).unwrap()).unwrap();
    let app = load_app(&db, name).unwrap();
    let engine = load_engine(&db).unwrap();
    let scope = app.data_scope(&engine).unwrap();
    let key = secret_key(&app.dir(&db).join("flat.key")).unwrap();
    let open = || TableTransaction::open(app.flat_dir(&db), scope, &key).unwrap();
    let row = nonzero(101).unwrap();
    let replacement = nonzero(102).unwrap();
    let active = [
        Value::Text("tenant-a|EU1"),
        Value::Text("zero-a"),
        Value::Text("mini-a"),
        Value::Integer(1),
        Value::Boolean(true),
    ];
    let mut tx = open();
    tx.put(table, row, None, &active).unwrap();
    let original = tx.commit().unwrap();

    let observed = open();
    let active_row = observed.get(table, row).unwrap().unwrap();
    assert_eq!(active_row.version, original);
    assert_eq!(active_row.values, active);
    drop(observed);

    let mut retired = active;
    retired[3] = Value::Integer(2);
    retired[4] = Value::Boolean(false);
    let mut tx = open();
    tx.put(table, row, Some(original), &retired).unwrap();
    let retirement = tx.commit().unwrap();
    assert!(retirement > original);

    let mut stale = open();
    assert!(matches!(
        stale.put(table, row, Some(original), &active),
        Err(TableError::Storage(ssdb_storage::Error::Conflict))
    ));
    drop(stale);

    // Every retained identifier independently rejects a new live row.
    for retained in 0..3 {
        let mut alias = [
            Value::Text("tenant-b|EU2"),
            Value::Text("zero-b"),
            Value::Text("mini-b"),
            Value::Integer(1),
            Value::Boolean(true),
        ];
        alias[retained] = active[retained];
        let mut candidate = open();
        assert!(matches!(
            candidate.put(table, replacement, None, &alias),
            Err(TableError::Unique)
        ));
        drop(candidate);
    }

    let reopened = open();
    let row_after = reopened.get(table, row).unwrap().unwrap();
    assert_eq!(row_after.values, retired);
    assert_eq!(row_after.version, retirement);
    assert!(reopened.get(table, replacement).unwrap().is_none());
    reopened.verify_indexes(table).unwrap();
    drop(reopened);

    let artifact = temp.path().join("retired.backup");
    backup(&db, name, &artifact).unwrap();
    let source_flat = app.flat_dir(&db);
    let source_generation = || {
        Rack::open_scoped(&source_flat, scope, &key)
            .unwrap()
            .generation()
    };
    let baseline_generation = source_generation();

    // Same-engine native backup from a different synthetic application.
    // Match its generation to the source to isolate the scope difference.
    let foreign_name = "zones-foreign";
    enroll(&db, foreign_name, Profile::Private).unwrap();
    let foreign_table =
        nonzero(create_table(&db, foreign_name, "horizon-zones", &specs).unwrap()).unwrap();
    let foreign = load_app(&db, foreign_name).unwrap();
    let foreign_scope = foreign.data_scope(&engine).unwrap();
    let foreign_key = secret_key(&foreign.dir(&db).join("flat.key")).unwrap();
    let foreign_path = foreign.flat_dir(&db);
    let foreign_generation = || {
        Rack::open_scoped(&foreign_path, foreign_scope, &foreign_key)
            .unwrap()
            .generation()
    };
    assert_ne!(foreign_scope.identity, scope.identity);
    assert_eq!(foreign_scope.epoch, scope.epoch);
    while foreign_generation() < baseline_generation {
        let generation = foreign_generation();
        let label = format!("foreign-{generation}");
        let mut step = TableTransaction::open(&foreign_path, foreign_scope, &foreign_key).unwrap();
        step.put(
            foreign_table,
            nonzero(generation + 1000).unwrap(),
            None,
            &[
                Value::Text(&label),
                Value::Text(&label),
                Value::Text(&label),
                Value::Integer(1),
                Value::Boolean(true),
            ],
        )
        .unwrap();
        step.commit().unwrap();
    }
    assert_eq!(foreign_generation(), baseline_generation);
    let foreign_archive = temp.path().join("foreign.backup");
    backup(&db, foreign_name, &foreign_archive).unwrap();
    assert!(restore(&db, name, &foreign_archive, "zones-wrong-source").is_err());
    assert!(!db.join("restores/zones-wrong-source/flat").exists());
    assert!(reconnect(&db, "zones-wrong-source", "zones-cross-copy").is_err());
    assert!(!db.join("apps/zones-cross-copy").exists());
    assert_eq!(source_generation(), baseline_generation);
    assert_eq!(foreign_generation(), baseline_generation);
    restore(&db, foreign_name, &foreign_archive, "zones-foreign-valid").unwrap();

    // Damage a copy of this synthetic artifact, never the valid backup.
    let damaged = temp.path().join("damaged.backup");
    let mut bytes = fs::read(&artifact).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&damaged, bytes).unwrap();
    let bad = db.join("restores/zones-bad");
    assert_eq!(
        restore(&db, name, &damaged, "zones-bad")
            .unwrap_err()
            .to_string(),
        "backup manifest or ciphertext failed verification"
    );
    assert!(bad.is_dir());
    assert!(!bad.join("flat").exists());
    assert_eq!(
        reconnect(&db, "zones-bad", "zones-bad-copy")
            .unwrap_err()
            .to_string(),
        "restore is not available"
    );
    assert!(!db.join("apps/zones-bad-copy").exists());
    assert_eq!(
        restore(&db, name, &artifact, "zones-bad")
            .unwrap_err()
            .to_string(),
        "restore destination already exists"
    );
    assert!(!bad.join("flat").exists());
    assert_eq!(source_generation(), baseline_generation);

    let restored = restore(&db, name, &artifact, "zones-restore").unwrap();
    let restored_scope = Scope {
        identity: scope.identity,
        epoch: nonzero(scope.epoch.get() + 1).unwrap(),
    };
    let restored_key = secret_key(&restored.join("flat.key")).unwrap();
    let marker_id = nonzero(209).unwrap();
    let destination_only = [
        Value::Text("tenant-restored|EU9"),
        Value::Text("zero-restored"),
        Value::Text("mini-restored"),
        Value::Integer(1),
        Value::Boolean(true),
    ];
    let mut held_restore =
        TableTransaction::open(restored.join("flat"), restored_scope, &restored_key).unwrap();
    held_restore
        .put(table, marker_id, None, &destination_only)
        .unwrap();
    let marker_version = held_restore.commit().unwrap();
    assert_eq!(
        restore(&db, name, &artifact, "zones-restore")
            .unwrap_err()
            .to_string(),
        "restore destination already exists"
    );
    assert!(open().get(table, marker_id).unwrap().is_none());
    let original_principal = app.principal;
    assert_eq!(
        reconnect(&db, "zones-restore", name)
            .unwrap_err()
            .to_string(),
        "application is already enrolled"
    );
    assert_eq!(load_app(&db, name).unwrap().principal, original_principal);
    assert_eq!(source_generation(), baseline_generation);
    let still_available =
        TableTransaction::open(restored.join("flat"), restored_scope, &restored_key).unwrap();
    let still_restored = still_available.get(table, marker_id).unwrap().unwrap();
    assert_eq!(still_restored.values, destination_only);
    assert_eq!(still_restored.version, marker_version);
    drop(still_available);
    reconnect(&db, "zones-restore", "zones-copy").unwrap();
    let copy = load_app(&db, "zones-copy").unwrap();
    let copy_scope = copy.data_scope(&engine).unwrap();
    let copy_key = secret_key(&copy.dir(&db).join("flat.key")).unwrap();
    let copy_flat = copy.flat_dir(&db);
    assert_eq!(copy_scope.identity, scope.identity);
    assert_eq!(copy_scope.epoch.get(), scope.epoch.get() + 1);
    assert_ne!(copy_flat, app.flat_dir(&db));
    assert_ne!(copy.principal, app.principal);

    // Check the old key and old data epoch independently.
    assert!(TableTransaction::open(&copy_flat, scope, &copy_key).is_err());
    assert!(TableTransaction::open(&copy_flat, copy_scope, &key).is_err());
    let copy_open = || TableTransaction::open(&copy_flat, copy_scope, &copy_key).unwrap();
    let checked = copy_open();
    let row_after = checked.get(table, row).unwrap().unwrap();
    assert_eq!(row_after.values, retired);
    assert_eq!(row_after.version, retirement);
    let restored_marker = checked.get(table, marker_id).unwrap().unwrap();
    assert_eq!(restored_marker.values, destination_only);
    assert_eq!(restored_marker.version, marker_version);
    checked.verify_indexes(table).unwrap();
    drop(checked);

    for retained in 0..3 {
        let mut alias = [
            Value::Text("tenant-b|EU2"),
            Value::Text("zero-b"),
            Value::Text("mini-b"),
            Value::Integer(1),
            Value::Boolean(true),
        ];
        alias[retained] = active[retained];
        assert!(matches!(
            copy_open().put(table, replacement, None, &alias),
            Err(TableError::Unique)
        ));
    }
    assert!(copy_open().get(table, replacement).unwrap().is_none());
    assert_eq!(open().get(table, row).unwrap().unwrap().values, retired);
    assert_eq!(source_generation(), baseline_generation);

    // Reconnect a separate, unmodified point from the original archive.
    // Its generation and logical data identity match the source; only
    // the native epoch/key are rotated by restore.
    restore(&db, name, &artifact, "zones-rotated-point").unwrap();
    reconnect(&db, "zones-rotated-point", "zones-rotated").unwrap();
    let rotated = load_app(&db, "zones-rotated").unwrap();
    let rotated_scope = rotated.data_scope(&engine).unwrap();
    let rotated_key = secret_key(&rotated.dir(&db).join("flat.key")).unwrap();
    let rotated_state = || {
        Rack::open_scoped(rotated.flat_dir(&db), rotated_scope, &rotated_key)
            .unwrap()
            .generation()
    };
    assert_eq!(rotated_scope.identity, scope.identity);
    assert_eq!(rotated_scope.epoch.get(), scope.epoch.get() + 1);
    assert_eq!(rotated_state(), baseline_generation);
    assert!(restore(&db, "zones-rotated", &artifact, "zones-old-epoch").is_err());
    assert!(!db.join("restores/zones-old-epoch/flat").exists());
    assert!(reconnect(&db, "zones-old-epoch", "zones-old-epoch-copy").is_err());
    assert_eq!(rotated_state(), baseline_generation);
    assert_eq!(source_generation(), baseline_generation);
    let rotated_archive = temp.path().join("rotated.backup");
    backup(&db, "zones-rotated", &rotated_archive).unwrap();
    restore(
        &db,
        "zones-rotated",
        &rotated_archive,
        "zones-current-epoch",
    )
    .unwrap();

    // Independently reconnect the second restore, then prove its actual
    // records and indexes are still the expected generation and scope.
    reconnect(&db, "zones-current-epoch", "zones-second-copy").unwrap();
    let second = load_app(&db, "zones-second-copy").unwrap();
    let second_scope = second.data_scope(&engine).unwrap();
    let second_key = secret_key(&second.dir(&db).join("flat.key")).unwrap();
    assert_eq!(second_scope.identity, scope.identity);
    assert_eq!(second_scope.epoch.get(), rotated_scope.epoch.get() + 1);
    assert_ne!(second.principal, rotated.principal);
    assert!(TableTransaction::open(second.flat_dir(&db), second_scope, &rotated_key).is_err());
    let second_tx =
        TableTransaction::open(second.flat_dir(&db), second_scope, &second_key).unwrap();
    let second_row = second_tx.get(table, row).unwrap().unwrap();
    assert_eq!(second_row.values, retired);
    assert_eq!(second_row.version, retirement);
    second_tx.verify_indexes(table).unwrap();
    drop(second_tx);
    assert_eq!(
        Rack::open_scoped(second.flat_dir(&db), second_scope, &second_key)
            .unwrap()
            .generation(),
        baseline_generation
    );
    // A repeat restore must preserve uniqueness reservations, not just bytes.
    for column in 0..3 {
        let mut duplicate = [
            Value::Text("tenant-second|EU7"),
            Value::Text("zero-second"),
            Value::Text("mini-second"),
            Value::Integer(1),
            Value::Boolean(true),
        ];
        duplicate[column] = active[column];
        let mut candidate =
            TableTransaction::open(second.flat_dir(&db), second_scope, &second_key).unwrap();
        assert!(matches!(
            candidate.put(table, replacement, None, &duplicate),
            Err(TableError::Unique)
        ));
    }
    let unchanged =
        TableTransaction::open(second.flat_dir(&db), second_scope, &second_key).unwrap();
    assert!(unchanged.get(table, replacement).unwrap().is_none());
    drop(unchanged);
    assert_eq!(rotated_state(), baseline_generation);

    // The stock deployment path selects the *current* source point,
    // unlike the explicit recovery point passed to the storage API.
    let post_backup = nonzero(103).unwrap();
    let marker = [
        Value::Text("tenant-c|EU3"),
        Value::Text("zero-c"),
        Value::Text("mini-c"),
        Value::Integer(1),
        Value::Boolean(true),
    ];
    let mut write_after_backup = open();
    write_after_backup
        .put(table, post_backup, None, &marker)
        .unwrap();
    let marker_version = write_after_backup.commit().unwrap();
    assert_eq!(
        source_generation(),
        baseline_generation.checked_add(1).unwrap()
    );
    let outdated = db.join("restores/zones-prior-point");
    assert_eq!(
        restore(&db, name, &artifact, "zones-prior-point")
            .unwrap_err()
            .to_string(),
        "backup manifest or ciphertext failed verification"
    );
    assert!(!outdated.join("flat").exists());
    assert_eq!(
        reconnect(&db, "zones-prior-point", "zones-prior-copy")
            .unwrap_err()
            .to_string(),
        "restore is not available"
    );
    assert!(!db.join("apps/zones-prior-copy").exists());
    let current = open();
    let saved_marker = current.get(table, post_backup).unwrap().unwrap();
    assert_eq!(saved_marker.values, marker);
    assert_eq!(saved_marker.version, marker_version);
    assert_eq!(current.get(table, row).unwrap().unwrap().values, retired);
    drop(current);

    // Preserve only the disposable artifact and explicitly held recovery
    // inputs, then remove the original synthetic database before restoring.
    let independent = tempfile::tempdir().unwrap();
    let saved = independent.path().join("recovery.backup");
    fs::copy(&artifact, &saved).unwrap();
    let backup_key =
        BackupKey::from_custody(zero(&read_secret(&db.join("engine/backup.key")).unwrap()));
    let next_epoch = nonzero(scope.epoch.get().checked_add(1).unwrap()).unwrap();
    let fresh_key = RackKey::from_custody(zero(&random_secret().unwrap()));
    temp.close().unwrap();
    assert!(!source_flat.exists());
    assert!(!db.exists());

    let wrong = independent.path().join("wrong-recovery-point");
    assert!(
        restore_backup(
            File::open(&saved).unwrap(),
            scope,
            baseline_generation.checked_add(1).unwrap(),
            &key,
            &backup_key,
            RestoreTarget {
                path: &wrong,
                epoch: next_epoch,
                key: &fresh_key
            },
        )
        .is_err()
    );
    assert!(!wrong.exists());

    let independent_flat = independent.path().join("recovered-data");
    restore_backup(
        File::open(&saved).unwrap(),
        scope,
        baseline_generation,
        &key,
        &backup_key,
        RestoreTarget {
            path: &independent_flat,
            epoch: next_epoch,
            key: &fresh_key,
        },
    )
    .unwrap();
    let independent_scope = Scope {
        identity: scope.identity,
        epoch: next_epoch,
    };
    assert!(TableTransaction::open(&independent_flat, scope, &fresh_key).is_err());
    assert!(TableTransaction::open(&independent_flat, independent_scope, &key).is_err());
    let fresh = TableTransaction::open(&independent_flat, independent_scope, &fresh_key).unwrap();
    let row_after = fresh.get(table, row).unwrap().unwrap();
    assert_eq!(row_after.values, retired);
    assert_eq!(row_after.version, retirement);
    fresh.verify_indexes(table).unwrap();
    assert!(fresh.get(table, post_backup).unwrap().is_none());
}
