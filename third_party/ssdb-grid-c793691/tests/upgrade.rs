use libssdb::{
    plan, require_frozen_v1, review_upgrade, select_as_engine, selection_bytes, AppTarget,
    ContractRange, UpgradeError, Version, FILTER, LIBRARY_VERSION, MUTATE, READ,
};

fn app(minimum: Version, required: u64, optional: u64) -> AppTarget<'static> {
    AppTarget {
        name: "shop-api",
        minimum_library: minimum,
        contract: ContractRange {
            minimum: 1,
            maximum: 1,
        },
        required,
        optional,
    }
}

#[test]
fn current_library_plans_a_v1_offer_and_accepts_a_narrower_engine() {
    let planned = plan(app(Version::new(0, 1, 0), READ | MUTATE, FILTER)).unwrap();
    assert_eq!(planned.library, LIBRARY_VERSION);
    let offer = planned.encode_offer();
    assert_eq!(&offer[..4], &[0, 1, 0, 1]);
    assert_eq!(
        u64::from_be_bytes(offer[4..12].try_into().unwrap()),
        READ | MUTATE
    );
    assert_eq!(u64::from_be_bytes(offer[12..].try_into().unwrap()), FILTER);
    let selected = select_as_engine(READ | MUTATE, planned.offer).unwrap();
    assert_eq!(
        planned
            .accept_selection(&selection_bytes(selected))
            .unwrap(),
        selected
    );
    assert!(planned.accept_selection(&[0; 10]).is_err());
}

#[test]
fn upgrade_rules_fail_closed() {
    assert_eq!(
        plan(app(Version::new(0, 2, 0), READ, 0)).unwrap_err(),
        UpgradeError::LibraryTooOld
    );
    assert_eq!(
        plan(app(Version::new(0, 1, 0), READ, READ)).unwrap_err(),
        UpgradeError::InvalidOffer
    );
    assert_eq!(
        plan(app(Version::new(0, 1, 0), 1 << 20, 0)).unwrap_err(),
        UpgradeError::ContractUnavailable
    );
    assert!(review_upgrade(Version::new(0, 1, 0), Version::new(0, 1, 2)).is_ok());
    assert!(review_upgrade(Version::new(0, 1, 0), Version::new(0, 2, 0)).is_err());
    assert!(require_frozen_v1().is_ok());
}

#[test]
fn missing_required_bit_is_rejected() {
    let planned = plan(app(Version::new(0, 1, 0), READ | MUTATE, FILTER)).unwrap();
    assert_eq!(
        select_as_engine(READ, planned.offer),
        Err(UpgradeError::EngineRejected)
    );
    let bytes = selection_bytes(libssdb::Selection {
        version: 1,
        features: READ,
    });
    assert_eq!(
        planned.accept_selection(&bytes),
        Err(UpgradeError::EngineRejected)
    );
    let mut wrong_version = bytes;
    wrong_version[1] = 2;
    assert!(planned.accept_selection(&wrong_version).is_err());
}

#[test]
fn catalog_names_the_same_v1_bits() {
    for (bit, name) in [
        (0, "READ"),
        (1, "MUTATE"),
        (2, "FILTER"),
        (3, "RELATION"),
        (4, "TRAVERSE"),
        (5, "ATOMIC_BATCH"),
    ] {
        assert!(libssdb::CATALOG.contains(&format!("\"bit\": {bit}, \"name\": \"{name}\"")));
    }
    assert!(libssdb::CATALOG.contains("\"library_version\": \"0.1.0\""));
}

#[test]
fn storage_line_refuses_unknown_migrations() {
    assert_eq!(
        libssdb::plan_storage(1, 1),
        Ok(libssdb::StorageMove::Unchanged)
    );
    assert_eq!(
        libssdb::plan_storage(2, 1),
        Err(libssdb::StoragePlanError::NewerThanEngine)
    );
    assert_eq!(
        libssdb::begin_upgrade(&libssdb::current_stamp(), 1),
        Err(libssdb::StoragePlanError::NoStep)
    );
    let open = libssdb::ReleaseStamp {
        generation: 2,
        engine: libssdb::Version::new(9, 0, 0),
        library: libssdb::Version::new(9, 0, 0),
        previous_generation: 1,
        previous_engine: libssdb::ENGINE_VERSION,
        previous_library: libssdb::LIBRARY_VERSION,
        upgrade_open: true,
    };
    let aborted = libssdb::rollback_stamp(&open).unwrap();
    assert_eq!(aborted.generation, 1);
    assert!(!aborted.upgrade_open);
    let finished = libssdb::ReleaseStamp {
        upgrade_open: false,
        ..open
    };
    assert_eq!(
        libssdb::rollback_stamp(&finished),
        Err(libssdb::StoragePlanError::Irreversible)
    );
    let bytes = libssdb::encode_stamp(&open).unwrap();
    assert_eq!(libssdb::decode_stamp(&bytes).unwrap(), open);
    assert!(libssdb::CATALOG.contains("\"storage_generation\": 1"));
}
