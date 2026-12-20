//! Disposable Central catalogue round trip against the native store.
use horizon_core::advisory::{
    IntentBinding, OperationName, OperationScope, OperationSelection, WorkerClass,
};
use horizon_core::catalogue::{AppKey, Name, NamedServices, Protocol, ServiceKey, ZoneKey};
use horizon_store::migration_audit::{LegacyCatalogueAudit, AUDIT_REQUESTS};
use horizon_store::migration_evidence::AuditCommitment;
use horizon_store::nonce::{Journal, Receipt, ReceiptState, RecordedDecision};
use horizon_store::{
    publication::{
        AppRevision, BatchEntry, MixedEntry, Publication, RevisionTarget, RevisionWrite, Target,
        WithdrawalEntry,
    },
    Error, Manifest, Store, TABLE,
};
use libssdb::client::{Outcome, ScalarRef, Session};
use std::{collections::BTreeSet, env, io::Write, num::NonZeroU64};

fn run() -> Result<(), Error> {
    let mut args = env::args().skip(1);
    let action = args.next().ok_or(Error::InvalidManifest)?;
    let endpoint = args.next().ok_or(Error::InvalidManifest)?;
    if args.next().is_some() {
        return Err(Error::InvalidManifest);
    }
    let name = |s: &str| Name::parse(s).expect("fixture name");
    let mut key = ServiceKey {
        app: AppKey {
            zone: ZoneKey {
                tenant: name("tenant-a"),
                zone: name("EU1"),
            },
            app: name("shop"),
            deployment: name("one"),
        },
        service: name("items"),
    };
    if action == "approval-boundary" || action == "approval-wrong-table" {
        use horizon_core::workforce::{Scope, Workload};
        use horizon_store::worker_approval::Registry;
        let registry = Registry::open(key.app.zone.tenant.clone(), &endpoint);
        if action == "approval-wrong-table" {
            assert!(matches!(registry, Err(Error::Schema)));
            return Ok(());
        }
        let registry = registry?;
        let mut scope = Scope {
            app: key.app,
            worker: name("worker"),
            workload: Workload::Request,
            capability: key.service,
            package: [4; 32],
            external: false,
        };
        assert!(matches!(
            registry.read([[1; 16]; 2], &scope),
            Err(Error::Rejected)
        ));
        assert_eq!(
            registry.register([0; 16], NonZeroU64::MIN, &scope, [1; 32]),
            Err(Error::Rejected)
        );
        use horizon_store::worker_approval::assignment::{Assignment, Attempt, OperationKind};
        let item = Assignment {
            scope: &scope,
            lease: &name("first"),
            commitment: [3; 32],
            expires: 150,
        };
        let attempt = Attempt {
            ids: std::array::from_fn(|i| [i as u8 + 1; 16]),
            new_capacity_row: NonZeroU64::MIN,
            new_receipt_row: NonZeroU64::new(2).unwrap(),
        };
        assert_eq!(
            registry.account_while(
                attempt,
                &item,
                100,
                OperationKind::Assign {
                    revision: 1,
                    approval: [1; 32],
                    limit: 1,
                    expected_worker: horizon_store::worker_approval::worker::ExpectedWorker {
                        identity: [5; 32],
                        signed_at: 99
                    }
                },
                &|| false
            ),
            Err(Error::Rejected)
        );
        assert_eq!(
            registry.receipt_while([[1; 16], [2; 16]], &item, &|| false),
            Err(Error::Rejected)
        );
        assert!(matches!(
            registry.worker_while([[1; 16], [2; 16]], &scope.app.zone, &scope.worker, &|| {
                false
            }),
            Err(Error::Rejected)
        ));
        assert_eq!(
            registry.enroll_worker(
                [0; 16],
                NonZeroU64::MIN,
                &scope.app.zone,
                &scope.worker,
                [5; 32],
                &|| true,
            ),
            Err(Error::Rejected)
        );
        scope.app.zone.tenant = name("other");
        assert!(matches!(
            registry.read([[1; 16], [2; 16]], &scope),
            Err(Error::Scope)
        ));
        println!("worker-approval-descriptor-and-pre-io-denials");
        return Ok(());
    }
    if action == "schema-legacy-shape" || action == "schema-migrated-shape" {
        let tenant = key.app.zone.tenant;
        let session = Session::open(&endpoint).map_err(|_| Error::Unavailable)?;
        let binding = session
            .endpoint()
            .tables
            .iter()
            .find(|table| table.name == TABLE)
            .ok_or(Error::Schema)?;
        assert_ne!(binding.id, 0);
        assert_ne!(binding.revision, 0);
        if action == "schema-legacy-shape" {
            assert_eq!(binding.columns, 6);
            Store::open(tenant.clone(), &endpoint)?;
            LegacyCatalogueAudit::open(tenant, &endpoint)?;
        } else {
            assert_eq!(binding.columns, 7);
            assert!(matches!(
                Store::open(tenant.clone(), &endpoint),
                Err(Error::Schema)
            ));
            assert!(matches!(
                Store::open_membership(tenant.clone(), &endpoint),
                Err(Error::Schema)
            ));
            assert!(matches!(
                LegacyCatalogueAudit::open(tenant, &endpoint),
                Err(Error::Schema)
            ));
        }
        // Do not print the endpoint, filesystem paths, keys or grants.
        println!("{} {}", binding.id, binding.revision);
        return Ok(());
    }
    if action == "schema-ambiguous-denied" {
        let tenant = key.app.zone.tenant;
        let session = Session::open(&endpoint).map_err(|_| Error::Unavailable)?;
        for (name, columns) in [(TABLE, 6), (horizon_store::MEMBERSHIP_TABLE, 7)] {
            assert!(session.endpoint().tables.iter().any(|table| {
                table.name == name && table.columns == columns && table.revision > 0
            }));
        }
        assert!(matches!(
            Store::open(tenant.clone(), &endpoint),
            Err(Error::Schema)
        ));
        assert!(matches!(
            Store::open_membership(tenant, &endpoint),
            Err(Error::Schema)
        ));
        println!("catalogue-mixed-valid-layouts-denied");
        return Ok(());
    }
    if action.starts_with("gateway-") {
        return gateway_run(&action, &endpoint);
    }
    if action == "backfill-handshake" {
        return backfill_handshake(&endpoint, key.app.zone.tenant);
    }
    if action.starts_with("audit-") {
        return audit_run(&action, &endpoint, key);
    }
    if action.starts_with("membership-") {
        return membership_run(&action, &endpoint, key);
    }
    if action.starts_with("preflight-") {
        return preflight_run(&action, &endpoint, key);
    }
    if action.starts_with("evidence-") {
        return evidence_run(&action, &endpoint, key.app.zone);
    }
    if action.starts_with("intent-") {
        return intent_run(&action, &endpoint, key);
    }
    if action.starts_with("zone-") {
        return zone_run(&action, &endpoint, key.app.zone);
    }
    if action.starts_with("nonce-") {
        return nonce_run(&action, &endpoint, key);
    }
    let row = NonZeroU64::new(42).unwrap();
    let store = Store::open(
        name(if action == "cross-rack" {
            "tenant-b"
        } else {
            "tenant-a"
        }),
        &endpoint,
    )?;
    let mut manifest = Manifest {
        protocol: Protocol::Http,
        operations: BTreeSet::from([OperationName::parse("GET /items").unwrap()]),
        max_payload_bytes: 64,
    };
    match action.as_str() {
        "withdrawal-atomic" | "withdrawal-reopen" => {
            key.service = name("withdrawn-item");
            let n = |value| NonZeroU64::new(value).unwrap();
            let created = Publication {
                service: &key,
                revision: 1,
                nonce: [110; 16],
                digest: [111; 32],
            };
            let withdrawn = Publication {
                revision: 2,
                nonce: [112; 16],
                digest: [113; 32],
                ..created
            };
            if action == "withdrawal-atomic" {
                store.commit_publication(
                    [101; 16],
                    Target::Create(n(71)),
                    n(72),
                    &created,
                    &manifest,
                )?;
                let current = store
                    .read([102; 16], [103; 16], &key)?
                    .expect("created row");
                let crossed = Publication {
                    nonce: created.nonce,
                    ..withdrawn
                };
                assert_eq!(
                    store.commit_withdrawal([104; 16], &current, n(73), &crossed),
                    Err(Error::Rejected)
                );
                assert!(store
                    .read([105; 16], [106; 16], &key)?
                    .expect("active after rejected commit")
                    .active());
                store.commit_withdrawal([107; 16], &current, n(73), &withdrawn)?;
            }
            let (a, b, c, d) = if action == "withdrawal-atomic" {
                (108, 109, 110, 111)
            } else {
                (112, 113, 114, 115)
            };
            let current = store
                .read([a; 16], [b; 16], &key)?
                .expect("durable tombstone");
            assert_eq!(current.revision(), 2);
            assert!(current.current_service().is_none());
            assert_eq!(
                store.inspect_publication([c; 16], [d; 16], &withdrawn)?,
                ReceiptState::Exact
            );
            println!("{action}-ok");
        }
        "mixed-fenced" | "mixed-fenced-reopen" => {
            let old = ServiceKey {
                service: name("mixed-old"),
                ..key.clone()
            };
            let new = ServiceKey {
                service: name("mixed-new"),
                ..key.clone()
            };
            let created = Publication {
                service: &old,
                revision: 1,
                nonce: [95; 16],
                digest: [1; 32],
            };
            let replacement = Publication {
                service: &new,
                nonce: [96; 16],
                digest: [2; 32],
                ..created
            };
            let withdrawn = Publication {
                revision: 2,
                nonce: [97; 16],
                digest: [3; 32],
                ..created
            };
            let replay = Publication {
                nonce: created.nonce,
                ..withdrawn
            };
            let fence = AppRevision {
                app: &key.app,
                revision: 3,
                digest: [4; 32],
            };
            let n = |v| NonZeroU64::new(v).unwrap();
            let id = |seq| {
                let mut id = [0xc7; 16];
                id[0] = seq;
                id[1] = 0xdb;
                id
            };
            if action == "mixed-fenced" {
                assert_eq!(store.read_fenced_revision(id(50), id(51), &key.app)?, None);
                store.commit_publication(
                    id(1),
                    Target::Create(n(111)),
                    n(112),
                    &created,
                    &manifest,
                )?;
                let current = store.read(id(2), id(3), &old)?.expect("seed service");
                let write = RevisionWrite {
                    target: RevisionTarget::Create(n(113)),
                    receipt_row: n(114),
                    revision: &fence,
                };
                let entries = |withdrawal| {
                    [
                        MixedEntry::Publish(BatchEntry {
                            target: Target::Create(n(115)),
                            nonce_row: n(116),
                            publication: &replacement,
                            manifest: &manifest,
                        }),
                        MixedEntry::Withdraw(WithdrawalEntry {
                            current: &current,
                            withdrawal,
                            nonce_row: n(117),
                        }),
                    ]
                };
                assert_eq!(
                    store.commit_fenced_mixed(id(4), &entries(&replay), &write),
                    Err(Error::Rejected)
                );
                assert_eq!(store.read(id(5), id(6), &new)?, None);
                assert!(store
                    .read(id(7), id(8), &old)?
                    .expect("rollback leaves active")
                    .active());
                assert_eq!(
                    store.inspect_batch_revision(id(9), id(10), &fence)?,
                    ReceiptState::NotFound
                );
                assert_eq!(store.read_fenced_revision(id(52), id(53), &key.app)?, None);
                store.commit_fenced_mixed(id(11), &entries(&withdrawn), &write)?;
            }
            let start = if action == "mixed-fenced" { 12 } else { 22 };
            let rev_id = if action == "mixed-fenced" { 54 } else { 64 };
            assert_eq!(
                store.read_fenced_revision(id(rev_id), id(rev_id + 1), &key.app)?,
                Some(3)
            );
            let mut other_app = key.app.clone();
            other_app.deployment = name("other-deployment");
            assert_eq!(
                store.read_fenced_revision(id(rev_id + 2), id(rev_id + 3), &other_app)?,
                None
            );
            other_app.zone.tenant = name("tenant-b");
            assert_eq!(
                store.read_fenced_revision(id(rev_id + 4), id(rev_id + 5), &other_app),
                Err(Error::Scope)
            );
            assert!(!store
                .read(id(start), id(start + 1), &old)?
                .expect("tombstone")
                .active());
            assert!(store
                .read(id(start + 2), id(start + 3), &new)?
                .expect("replacement")
                .active());
            assert_eq!(
                store.inspect_batch_revision(id(start + 4), id(start + 5), &fence)?,
                ReceiptState::Exact
            );
            assert_eq!(
                store.inspect_publication(id(start + 6), id(start + 7), &withdrawn)?,
                ReceiptState::Exact
            );
            assert_eq!(
                store.inspect_publication(id(start + 8), id(start + 9), &replacement)?,
                ReceiptState::Exact
            );
            let missing = ServiceKey {
                service: name("not-enrolled"),
                ..key.clone()
            };
            let names = NamedServices::new(&[&new, &missing, &old]).map_err(|_| Error::Scope)?;
            let start = if action == "mixed-fenced" { 80 } else { 90 };
            let observations = store.read_named(
                &names,
                &[
                    [id(start), id(start + 1)],
                    [id(start + 2), id(start + 3)],
                    [id(start + 4), id(start + 5)],
                ],
            )?;
            let [Some(active), None, Some(tombstone)] = observations.as_slice() else {
                return Err(Error::UnexpectedReply);
            };
            assert!(active.active());
            assert_eq!(active.revision(), 1);
            assert!(!tombstone.active());
            assert_eq!(tombstone.revision(), 2);
            println!("{action}-ok");
        }
        "withdrawal-fenced" | "withdrawal-fenced-reopen" => {
            let first = ServiceKey {
                service: name("fenced-one"),
                ..key.clone()
            };
            let auxiliary = ServiceKey {
                service: name("fenced-auxiliary"),
                ..key.clone()
            };
            let omitted = ServiceKey {
                service: name("fenced-two"),
                ..key.clone()
            };
            let one = Publication {
                service: &first,
                revision: 2,
                nonce: [93; 16],
                digest: [6; 32],
            };
            let aux = Publication {
                service: &auxiliary,
                revision: 2,
                nonce: [94; 16],
                digest: [7; 32],
            };
            let replay = Publication {
                nonce: [91; 16],
                ..one
            };
            let fence = AppRevision {
                app: &key.app,
                revision: 5,
                digest: [8; 32],
            };
            let n = |v| NonZeroU64::new(v).unwrap();
            let id = |seq| {
                let mut id = [0x96; 16];
                id[0] = seq;
                id[1] = 0xa5;
                id
            };
            if action == "withdrawal-fenced" {
                store.register(id(1), n(101), &auxiliary, &manifest)?;
                let first_before = store.read(id(2), id(3), &first)?.expect("first active");
                let aux_before = store
                    .read(id(4), id(5), &auxiliary)?
                    .expect("auxiliary active");
                let old_fence = store
                    .read_app_revision(id(6), id(7), &key.app)?
                    .expect("publication fence");
                let write = RevisionWrite {
                    target: RevisionTarget::Advance(&old_fence),
                    receipt_row: n(102),
                    revision: &fence,
                };
                let entries = |first_withdrawal| {
                    [
                        WithdrawalEntry {
                            current: &aux_before,
                            withdrawal: &aux,
                            nonce_row: n(103),
                        },
                        WithdrawalEntry {
                            current: &first_before,
                            withdrawal: first_withdrawal,
                            nonce_row: n(104),
                        },
                    ]
                };
                assert_eq!(
                    store.commit_fenced_withdrawals(id(8), &entries(&replay), &write),
                    Err(Error::Rejected)
                );
                assert!(store
                    .read(id(9), id(10), &auxiliary)?
                    .expect("rollback preserves auxiliary")
                    .active());
                assert_eq!(
                    store.inspect_batch_revision(id(11), id(12), &fence)?,
                    ReceiptState::NotFound
                );
                store.commit_fenced_withdrawals(id(13), &entries(&one), &write)?;
            }
            let start = if action == "withdrawal-fenced" {
                14
            } else {
                24
            };
            for (offset, key) in [(0, &first), (2, &auxiliary)] {
                let row = store
                    .read(id(start + offset), id(start + offset + 1), key)?
                    .expect("tombstone");
                assert!(!row.active());
                assert_eq!(row.revision(), 2);
            }
            assert!(store
                .read(id(start + 4), id(start + 5), &omitted)?
                .expect("omitted service")
                .active());
            assert_eq!(
                store.inspect_batch_revision(id(start + 6), id(start + 7), &fence)?,
                ReceiptState::Exact
            );
            println!("{action}-ok");
        }
        "publication-fenced" | "publication-fenced-reopen" => {
            let first_key = ServiceKey {
                service: name("fenced-one"),
                ..key.clone()
            };
            let second_key = ServiceKey {
                service: name("fenced-two"),
                ..key.clone()
            };
            let a = Publication {
                service: &first_key,
                revision: 1,
                nonce: [91; 16],
                digest: [1; 32],
            };
            let replay = Publication {
                service: &second_key,
                digest: [2; 32],
                ..a
            };
            let second = Publication {
                nonce: [92; 16],
                ..replay
            };
            let first_fence = AppRevision {
                app: &key.app,
                revision: 2,
                digest: [3; 32],
            };
            let second_fence = AppRevision {
                revision: 4,
                digest: [4; 32],
                ..first_fence
            };
            let n = |v| NonZeroU64::new(v).unwrap();
            let request = |seq| {
                let mut id = [0x69; 16];
                id[0] = seq;
                id[1] = 0x5a;
                id
            };
            let entry = |publication, row, receipt| BatchEntry {
                target: Target::Create(n(row)),
                nonce_row: n(receipt),
                publication,
                manifest: &manifest,
            };
            if action == "publication-fenced" {
                store.commit_fenced_batch(
                    request(1),
                    &[entry(&a, 81, 82)],
                    &RevisionWrite {
                        target: RevisionTarget::Create(n(83)),
                        receipt_row: n(84),
                        revision: &first_fence,
                    },
                )?;
                let anchor = store
                    .read_app_revision(request(2), request(3), &key.app)?
                    .expect("first anchor");
                let advance = || RevisionWrite {
                    target: RevisionTarget::Advance(&anchor),
                    receipt_row: n(85),
                    revision: &second_fence,
                };
                assert_eq!(
                    store.commit_fenced_batch(request(4), &[entry(&replay, 86, 87)], &advance()),
                    Err(Error::Rejected)
                );
                assert_eq!(store.read(request(5), request(6), &second_key)?, None);
                assert_eq!(
                    store.inspect_batch_revision(request(7), request(8), &second_fence)?,
                    ReceiptState::NotFound
                );
                store.commit_fenced_batch(request(9), &[entry(&second, 86, 87)], &advance())?;
                let current = store
                    .read_app_revision(request(10), request(11), &key.app)?
                    .expect("advanced anchor");
                assert_eq!(
                    store.commit_fenced_batch(
                        request(12),
                        &[entry(&second, 88, 89)],
                        &RevisionWrite {
                            target: RevisionTarget::Advance(&current),
                            receipt_row: n(90),
                            revision: &first_fence,
                        }
                    ),
                    Err(Error::Rejected)
                );
            }
            let start = if action == "publication-fenced" {
                13
            } else {
                19
            };
            for (offset, revision) in [(0, &first_fence), (2, &second_fence)] {
                assert_eq!(
                    store.inspect_batch_revision(
                        request(start + offset),
                        request(start + offset + 1),
                        revision
                    )?,
                    ReceiptState::Exact
                );
            }
            assert!(store
                .read(request(start + 4), request(start + 5), &second_key)?
                .expect("second row")
                .active());
            println!("{action}-ok");
        }
        "publication-batch" => {
            let key_for = |service| ServiceKey {
                service: name(service),
                ..key.clone()
            };
            let one = key_for("batch-a");
            let two = key_for("batch-b");
            let three = key_for("batch-c");
            let four = key_for("batch-d");
            let pub_a = Publication {
                service: &one,
                revision: 1,
                nonce: [31; 16],
                digest: [41; 32],
            };
            let pub_b = Publication {
                service: &two,
                nonce: [32; 16],
                digest: [42; 32],
                ..pub_a
            };
            let replay = Publication {
                service: &three,
                digest: [43; 32],
                ..pub_a
            };
            let valid = Publication {
                service: &four,
                nonce: [33; 16],
                digest: [44; 32],
                ..pub_a
            };
            let n = |value| NonZeroU64::new(value).unwrap();
            let item = |p, r, receipt| BatchEntry {
                target: Target::Create(n(r)),
                nonce_row: n(receipt),
                publication: p,
                manifest: &manifest,
            };
            store.commit_publication_batch(
                [221; 16],
                &[item(&pub_b, 53, 51), item(&pub_a, 54, 52)],
            )?;
            assert_eq!(
                store.inspect_publication([222; 16], [223; 16], &pub_a)?,
                ReceiptState::Exact
            );
            assert_eq!(
                store.inspect_publication([224; 16], [225; 16], &pub_b)?,
                ReceiptState::Exact
            );
            assert_eq!(
                store.commit_publication_batch(
                    [226; 16],
                    &[item(&valid, 55, 56), item(&replay, 57, 58)]
                ),
                Err(Error::Rejected)
            );
            assert_eq!(store.read([227; 16], [228; 16], &four)?, None);
            assert_eq!(
                store.inspect_publication([229; 16], [230; 16], &valid)?,
                ReceiptState::NotFound
            );
            println!("publication-batch-atomic-replay-rollback");
        }
        "publication-atomic" | "publication-reopen" => {
            let entry = Publication {
                service: &key,
                revision: 1,
                nonce: [1; 16],
                digest: [2; 32],
            };
            let nonce_row = NonZeroU64::new(43).unwrap();
            if action == "publication-atomic" {
                store.commit_publication(
                    [201; 16],
                    Target::Create(row),
                    nonce_row,
                    &entry,
                    &manifest,
                )?;
                let alias = ServiceKey {
                    service: name("notes"),
                    ..key.clone()
                };
                let repeat = Publication {
                    service: &alias,
                    digest: [3; 32],
                    ..entry
                };
                assert_eq!(
                    store.commit_publication(
                        [202; 16],
                        Target::Create(NonZeroU64::new(44).unwrap()),
                        NonZeroU64::new(45).unwrap(),
                        &repeat,
                        &manifest
                    ),
                    Err(Error::Rejected)
                );
                assert_eq!(store.read([203; 16], [204; 16], &alias)?, None);
                assert_eq!(
                    store.inspect_publication([205; 16], [206; 16], &repeat)?,
                    ReceiptState::Conflicting
                );
            }
            let first_id = if action == "publication-atomic" {
                207
            } else {
                211
            };
            assert_eq!(
                store.inspect_publication([first_id; 16], [first_id + 1; 16], &entry)?,
                ReceiptState::Exact
            );
            assert_eq!(
                store
                    .read([first_id + 2; 16], [first_id + 3; 16], &key)?
                    .unwrap()
                    .revision(),
                1
            );
            println!("{action}-metadata-and-receipt-exact");
        }
        "create-update" => {
            store.register([1; 16], row, &key, &manifest)?;
            let first = store
                .read([2; 16], [3; 16], &key)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(first.revision(), 1);
            assert_eq!(first.manifest(), Some(&manifest));
            manifest.max_payload_bytes = 128;
            store.revise([4; 16], &first, &manifest)?;
            assert_eq!(
                store.revise([5; 16], &first, &manifest),
                Err(Error::Rejected)
            );
            let fresh = store
                .read([6; 16], [7; 16], &key)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(fresh.revision(), 2);
            assert_eq!(fresh.manifest(), Some(&manifest));
            let operation = OperationName::parse("GET /items").unwrap();
            let current = fresh.current_service().ok_or(Error::UnexpectedReply)?;
            let matching = OperationSelection {
                key: &key,
                operation: &operation,
                protocol: Protocol::Http,
                revision: 2,
                payload_bytes: 128,
            };
            assert!(current.lists(&matching));
            assert!(!current.lists(&OperationSelection {
                revision: 1,
                ..matching
            }));
            println!("catalogue-create-update-stale-denied");
        }
        "restart-read-withdraw" => {
            manifest.max_payload_bytes = 128;
            let existing = store
                .read([8; 16], [9; 16], &key)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(existing.revision(), 2);
            assert_eq!(existing.manifest(), Some(&manifest));
            store.withdraw([10; 16], &existing)?;
            let withdrawn = store
                .read([11; 16], [12; 16], &key)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(withdrawn.revision(), 3);
            assert_eq!(withdrawn.manifest(), None);
            assert!(withdrawn.current_service().is_none());
            assert_eq!(
                store.revise([13; 16], &withdrawn, &manifest),
                Err(Error::Withdrawn)
            );
            println!("catalogue-restart-read-exact-withdrawn-fenced");
        }
        "check-enrollment" => {
            println!("catalogue-private-endpoint-and-table-shape");
        }
        "cross-rack" => {
            assert_eq!(store.read([14; 16], [15; 16], &key), Err(Error::Scope));
            // Same application coordinates in the other enrollment must still
            // resolve nothing; this is an actual index lookup, not only a precheck.
            key.app.zone.tenant = name("tenant-b");
            assert_eq!(store.read([16; 16], [17; 16], &key)?, None);
            let other = Session::open(endpoint)
                .and_then(|s| s.bind(TABLE))
                .map_err(|_| Error::Unavailable)?;
            let owner_key = "tenant-a|EU1|shop|one|items";
            assert_eq!(
                other
                    .locate([18; 16], 0, ScalarRef::Text(owner_key))
                    .map_err(|_| Error::Unavailable)?,
                None
            );
            assert_eq!(
                other
                    .read([19; 16], row.get(), &[0])
                    .map_err(|_| Error::Unavailable)?,
                Outcome::Missing
            );
            println!("catalogue-cross-tenant-scope-and-other-rack-missing");
        }
        _ => return Err(Error::InvalidManifest),
    }
    Ok(())
}

fn gateway_run(action: &str, endpoint: &str) -> Result<(), Error> {
    use horizon_core::{
        gateway::{PublicHost, PublicMethod, PublicPath},
        gateway_fence::RouteKey,
    };
    use horizon_store::gateway_registry::{GatewayRegistry, Reservation, Transition};
    let store = GatewayRegistry::open(endpoint)?;
    let owner = Name::parse("tenant-a").unwrap();
    let other = Name::parse("tenant-b").unwrap();
    let host = PublicHost::parse("shop.example.test").unwrap();
    let route = || RouteKey {
        method: PublicMethod::Get,
        path: PublicPath::parse("/items").unwrap(),
    };
    let reservation = |owner| Reservation {
        host: host.clone(),
        owner,
        proof_revision: 1,
        verified_until_ms: 100,
    };
    if action == "gateway-bad-index" {
        assert!(store
            .reserve(
                [41; 16],
                [42; 16],
                NonZeroU64::new(1).unwrap(),
                reservation(&owner),
                10
            )
            .is_err());
        let native = Session::open(endpoint)
            .and_then(|session| session.bind(horizon_store::gateway_registry::TABLE))
            .map_err(|_| Error::Unavailable)?;
        assert_eq!(
            native
                .read([43; 16], 1, &[0])
                .map_err(|_| Error::Unavailable)?,
            Outcome::Missing
        );
    } else if action == "gateway-write" {
        store.reserve(
            [31; 16],
            [1; 16],
            NonZeroU64::new(1).unwrap(),
            reservation(&owner),
            10,
        )?;
        assert_eq!(
            store.reserve(
                [32; 16],
                [2; 16],
                NonZeroU64::new(2).unwrap(),
                reservation(&other),
                10
            ),
            Err(Error::Rejected)
        );
        let state = store
            .read([3; 16], [4; 16], &host, &owner)?
            .ok_or(Error::UnexpectedReply)?;
        assert_eq!(
            store.read([5; 16], [6; 16], &host, &other).err(),
            Some(Error::Scope)
        );
        store.apply(
            [7; 16],
            &state,
            Transition::Publish {
                route: route(),
                revision: 1,
                digest: [1; 32],
            },
            12,
        )?;
        assert_eq!(
            store.apply([8; 16], &state, Transition::Revoke, 12),
            Err(Error::Rejected)
        );
    } else if action == "gateway-revoke" {
        let state = store
            .read([9; 16], [10; 16], &host, &owner)?
            .ok_or(Error::UnexpectedReply)?;
        assert_eq!(
            state
                .state()
                .active_route(&route(), 14)
                .unwrap()
                .config_digest,
            [1; 32]
        );
        store.apply([11; 16], &state, Transition::Revoke, 14)?;
    } else if action == "gateway-reopen-revoked" {
        let state = store
            .read([12; 16], [13; 16], &host, &owner)?
            .ok_or(Error::UnexpectedReply)?;
        assert!(state.state().claim().revoked);
        assert_eq!(state.state().routes().len(), 1);
        assert_eq!(state.state().active_route(&route(), 15), None);
    } else {
        return Err(Error::InvalidManifest);
    }
    println!("{action}: native exact domain and publication fence");
    Ok(())
}

fn backfill_handshake(endpoint: &str, tenant: Name) -> Result<(), Error> {
    let ids = |seed: u8| {
        std::array::from_fn::<_, AUDIT_REQUESTS, _>(|index| {
            [seed + u8::try_from(index).expect("bounded audit"); 16]
        })
    };
    let phase = |expected: &str, marker: &str| -> Result<(), Error> {
        println!("{marker}");
        std::io::stdout().flush().map_err(|_| Error::Unavailable)?;
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|_| Error::Unavailable)?;
        if line.trim_end() != expected {
            return Err(Error::Rejected);
        }
        Ok(())
    };
    let mut baseline = LegacyCatalogueAudit::open(tenant.clone(), endpoint)?.snapshot(&ids(150))?;
    let saved = baseline.commitment()?.encode();
    phase("migrated", "backfill-source-observed")?;
    assert_eq!(
        baseline.preview_backfill(endpoint, &ids(50))?.pending_rows,
        2
    );
    assert!(matches!(
        baseline.verify_backfill(endpoint, &ids(85)),
        Err(Error::Schema)
    ));
    let batch = baseline
        .prepare_backfill_batch_in_quiesced_scope(endpoint, &ids(110))?
        .ok_or(Error::UnexpectedReply)?;
    assert_eq!(batch.row_count(), 2);
    batch.submit([169; 16])?;
    assert_eq!(
        baseline.preview_backfill(endpoint, &ids(175))?.pending_rows,
        0
    );
    // Recovery depends only on the portable commitment, not the raw source.
    drop(baseline);
    phase("reopened", "backfill-native-commit-observed")?;
    let verified =
        AuditCommitment::decode(&saved)?.verify_candidate(&tenant, endpoint, &ids(200))?;
    assert_eq!(verified.counts.active, 1);
    assert_eq!(verified.counts.tombstones, 1);
    assert!(matches!(
        Store::open_membership(tenant, endpoint),
        Err(Error::Schema)
    ));
    println!("backfill-reopened-exact-membership-disabled");
    Ok(())
}

fn audit_run(action: &str, endpoint: &str, first: ServiceKey) -> Result<(), Error> {
    let tenant = &first.app.zone.tenant;
    let prior = action == "audit-start";
    let other = ServiceKey {
        service: Name::parse("legacy-retired").unwrap(),
        ..first.clone()
    };
    if prior {
        let store = Store::open(tenant.clone(), endpoint)?;
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /items").unwrap()]),
            max_payload_bytes: 64,
        };
        store.register([1; 16], NonZeroU64::new(1).unwrap(), &first, &manifest)?;
        store.register([2; 16], NonZeroU64::new(2).unwrap(), &other, &manifest)?;
        let stored = store
            .read([3; 16], [4; 16], &other)?
            .ok_or(Error::UnexpectedReply)?;
        store.withdraw([5; 16], &stored)?;
    } else if action != "audit-reopen" {
        return Err(Error::InvalidManifest);
    }
    let seed = if prior { 30 } else { 80 };
    let ids = std::array::from_fn::<_, AUDIT_REQUESTS, _>(|index| {
        [seed + u8::try_from(index).expect("bounded audit"); 16]
    });
    let reader = LegacyCatalogueAudit::open(tenant.clone(), endpoint)?;
    let (generation, counts) = reader.verify(&ids)?;
    assert!(generation > 0);
    assert_eq!(counts.active, 1);
    assert_eq!(counts.tombstones, 1);
    assert_eq!(
        counts.publication_receipts + counts.revision_fences + counts.revision_receipts,
        0
    );
    // Compare detects the unopened legacy layout without acting on it.
    assert!(matches!(
        reader
            .snapshot(&ids.map(|mut id| {
                id[15] = 1;
                id
            }))?
            .verify_backfill(endpoint, &ids),
        Err(Error::Schema)
    ));
    println!("{action}: audited active and withdrawn rows, legacy cutover denied");
    Ok(())
}

fn membership_run(action: &str, endpoint: &str, items: ServiceKey) -> Result<(), Error> {
    let name = |s: &str| Name::parse(s).expect("fixture name");
    let n = |v| NonZeroU64::new(v).unwrap();
    let tenant = &items.app.zone.tenant;
    if action == "membership-legacy-denied" {
        assert!(matches!(
            Store::open_membership(tenant.clone(), endpoint),
            Err(Error::Schema)
        ));
        return Ok(());
    }
    assert!(matches!(
        Store::open(tenant.clone(), endpoint),
        Err(Error::Schema)
    ));
    let store = Store::open_membership(tenant.clone(), endpoint)?;
    if action == "membership-enrollment" {
        return Ok(());
    }
    let sibling = ServiceKey {
        app: AppKey {
            deployment: name("two"),
            ..items.app.clone()
        },
        service: name("spares"),
    };
    let retired = ServiceKey {
        service: name("retired"),
        ..items.clone()
    };
    let empty = AppKey {
        app: name("empty"),
        ..items.app.clone()
    };
    let mut other_tenant = items.app.clone();
    other_tenant.zone.tenant = name("outside");
    let manifest = Manifest {
        protocol: Protocol::Http,
        operations: BTreeSet::from([OperationName::parse("GET /items").unwrap()]),
        max_payload_bytes: 64,
    };
    if action == "membership-write" {
        let published = Publication {
            service: &items,
            revision: 1,
            nonce: [110; 16],
            digest: [111; 32],
        };
        let revision = AppRevision {
            app: &items.app,
            revision: 1,
            digest: [112; 32],
        };
        store.commit_fenced_batch(
            [1; 16],
            &[BatchEntry {
                target: Target::Create(n(1)),
                nonce_row: n(2),
                publication: &published,
                manifest: &manifest,
            }],
            &RevisionWrite {
                target: RevisionTarget::Create(n(3)),
                receipt_row: n(4),
                revision: &revision,
            },
        )?;
        store.register([2; 16], n(5), &sibling, &manifest)?;
        store.register([3; 16], n(6), &retired, &manifest)?;
        let found = store
            .read([4; 16], [5; 16], &retired)?
            .ok_or(Error::UnexpectedReply)?;
        store.withdraw([6; 16], &found)?;
        assert_eq!(store.read_membership([7; 16], &items.app)?, [name("items")]);
    } else if action != "membership-reopen" {
        return Err(Error::InvalidManifest);
    }
    let offset = if action == "membership-reopen" {
        20
    } else {
        10
    };
    assert_eq!(
        store.read_membership([offset; 16], &items.app)?,
        [name("items")]
    );
    assert_eq!(
        store.read_membership([offset + 1; 16], &sibling.app)?,
        [name("spares")]
    );
    assert!(store.read_membership([offset + 2; 16], &empty)?.is_empty());
    assert_eq!(
        store.read_membership([offset + 3; 16], &other_tenant),
        Err(Error::Scope)
    );
    println!(
        "{action}: exact deployment names; retired service, receipts, and foreign scope excluded"
    );
    Ok(())
}

fn nonce_run(action: &str, endpoint: &str, service: ServiceKey) -> Result<(), Error> {
    let name = |s| Name::parse(s).expect("fixture name");
    let destination = service.app.zone.clone();
    let intent = IntentBinding {
        scope: OperationScope {
            service,
            destination,
            operation: OperationName::parse("GET /items").unwrap(),
            worker_class: WorkerClass::Transport,
        },
        intent_nonce: [10; 16],
        payload_sha256: [11; 32],
        catalogue_revision: 1,
        grant_revision: 2,
        workflow_revision: 3,
        worker: name("worker-one"),
    };
    let mut receipt = Receipt {
        admission_nonce: [12; 16],
        intent: &intent,
        application_key: [13; 32],
        region_key: [14; 32],
        admitted_at_seconds: 200,
        decision: RecordedDecision::PolicyEligibleAdvisory,
    };
    let journal = Journal::open(
        name(if action == "nonce-other-rack" {
            "tenant-b"
        } else {
            "tenant-a"
        }),
        endpoint,
    )?;
    let row = NonZeroU64::new(87).unwrap();
    match action {
        "nonce-enrollment" => println!("nonce-native-private-table-shape"),
        "nonce-id-boundary" => {
            assert_eq!(journal.insert([0; 16], row, &receipt), Err(Error::Rejected));
            for (locate, read) in [([0; 16], [1; 16]), ([1; 16], [0; 16]), ([2; 16], [2; 16])] {
                assert_eq!(
                    journal.inspect(locate, read, &receipt),
                    Err(Error::Rejected)
                );
            }
            println!("nonce-invalid-native-ids-denied-before-io");
        }
        "nonce-insert" => {
            journal.insert([31; 16], row, &receipt)?;
            receipt.decision = RecordedDecision::WorkerNotReady;
            assert_eq!(
                journal.insert([32; 16], row.saturating_add(1), &receipt),
                Err(Error::Rejected)
            );
            println!("nonce-same-regional-key-denied-even-with-different-row-and-decision");
        }
        "nonce-restart" => {
            assert_eq!(
                journal.inspect([33; 16], [34; 16], &receipt)?,
                ReceiptState::Exact
            );
            receipt.admitted_at_seconds += 1;
            assert_eq!(
                journal.inspect([35; 16], [36; 16], &receipt)?,
                ReceiptState::Conflicting
            );
            receipt.admission_nonce[0] ^= 1;
            assert_eq!(
                journal.inspect([37; 16], [38; 16], &receipt)?,
                ReceiptState::NotFound
            );
            println!("nonce-restart-reconciliation-exact-conflicting-and-missing");
        }
        "nonce-other-rack" => {
            assert_eq!(
                journal.inspect([39; 16], [40; 16], &receipt),
                Err(Error::Scope)
            );
            let private_view = Session::open(endpoint)
                .and_then(|s| s.bind(horizon_store::nonce::TABLE))
                .map_err(|_| Error::Unavailable)?;
            let owner_key = format!("tenant-a|EU1|{}", "0c".repeat(16));
            assert_eq!(
                private_view
                    .locate([41; 16], 0, ScalarRef::Text(&owner_key))
                    .map_err(|_| Error::Unavailable)?,
                None
            );
            assert_eq!(
                private_view
                    .read([42; 16], row.get(), &[0])
                    .map_err(|_| Error::Unavailable)?,
                Outcome::Missing
            );
            println!("nonce-cross-rack-key-and-row-not-visible");
        }
        _ => return Err(Error::InvalidManifest),
    }
    Ok(())
}

fn zone_run(action: &str, endpoint: &str, key: ZoneKey) -> Result<(), Error> {
    use horizon_core::catalogue::Zone;
    use horizon_store::zone::Registry;
    let n = |s| Name::parse(s).unwrap();
    let store = Registry::open(key.tenant.clone(), endpoint)?;
    let foreign = Registry::open(n("tenant-b"), endpoint)?;
    let mut zone = Zone {
        key,
        zero_id: n("zero-a"),
        mini_id: n("mini-a"),
    };
    let row = NonZeroU64::new(101).unwrap();
    match action {
        "zone-enrollment" => println!("zone-native-private-table-shape"),
        "zone-id-boundary" => {
            assert_eq!(store.register([0; 16], row, &zone), Err(Error::Rejected));
            for (locate, read) in invalid_read_id_pairs() {
                assert_eq!(store.read(locate, read, &zone.key), Err(Error::Rejected));
            }
            assert_eq!(
                store.read_while([81; 16], [82; 16], &zone.key, &|| false),
                Err(Error::Rejected)
            );
            let pin = horizon_core::zonal_v2::HostPin {
                zone: &zone,
                placement_revision: NonZeroU64::MIN,
                native_host_id: "fixture.native-one",
            };
            assert_eq!(
                store.check_installed_v2_while(
                    [[110; 16], [111; 16]],
                    [[111; 16], [112; 16]],
                    &pin,
                    NonZeroU64::MIN,
                    &|| panic!("reused ID must not proceed to authority check"),
                    || panic!("reused ID must not read installed host"),
                ),
                Err(Error::Rejected)
            );
            assert_eq!(
                store.check_installed_v2_while(
                    [[110; 16], [111; 16]],
                    [[112; 16], [113; 16]],
                    &pin,
                    NonZeroU64::MIN,
                    &|| false,
                    || panic!("expired authority must not read installed host"),
                ),
                Err(Error::Rejected)
            );
            println!("zone-v2-reused-id-and-expired-authority-denied-without-serving");
            println!("zone-invalid-native-ids-and-expired-authorization-denied-before-io");
        }
        "zone-register" => {
            store.register([61; 16], row, &zone)?;
            let mut alias = zone.clone();
            alias.key.tenant = n("tenant-b");
            alias.key.zone = n("EU2");
            alias.mini_id = n("mini-b");
            assert_eq!(
                foreign.register([62; 16], row.saturating_add(1), &alias),
                Err(Error::Rejected)
            );
            alias.zero_id = n("zero-b");
            alias.mini_id = zone.mini_id.clone();
            assert_eq!(
                foreign.register([63; 16], row.saturating_add(1), &alias),
                Err(Error::Rejected)
            );
            assert_eq!(
                foreign.read([64; 16], [65; 16], &zone.key),
                Err(Error::Scope)
            );
            assert_eq!(foreign.read([66; 16], [67; 16], &alias.key)?, None);
            let mut duplicate = zone.clone();
            duplicate.zero_id = n("zero-unused");
            duplicate.mini_id = n("mini-unused");
            assert_eq!(
                store.register([68; 16], row.saturating_add(1), &duplicate),
                Err(Error::Rejected)
            );
            println!("zone-global-zero-mini-and-exact-zone-conflicts");
        }
        "zone-v2-before-restart" | "zone-v2-after-restart" | "zone-v2-after-retirement" => {
            use horizon_core::zonal_v2::HostPin;
            use horizon_store::zone::InstalledV2Observation;
            use std::cell::Cell;
            let pin = HostPin {
                zone: &zone,
                placement_revision: NonZeroU64::MIN,
                native_host_id: "fixture.native-one",
            };
            let installation_generation = NonZeroU64::new(5).unwrap();
            let host = || {
                let observed_at = std::time::Instant::now();
                InstalledV2Observation {
                    zone: zone.key.clone(),
                    native_host_id: pin.native_host_id.into(),
                    installation_generation,
                    observed_at,
                    valid_until: observed_at + std::time::Duration::from_secs(30),
                }
            };
            let check = |first: u8, observed: &dyn Fn() -> Result<Option<InstalledV2Observation>, Error>| {
                store.check_installed_v2_while(
                    [[first; 16], [first + 1; 16]],
                    [[first + 2; 16], [first + 3; 16]],
                    &pin,
                    installation_generation,
                    &|| true,
                    observed,
                )
            };
            match action {
                "zone-v2-before-restart" => {
                    let reads = Cell::new(0);
                    check(110, &|| {
                        reads.set(reads.get() + 1);
                        Ok(Some(host()))
                    })?;
                    assert_eq!(reads.get(), 2);
                    let reads = Cell::new(0);
                    assert_eq!(
                        check(114, &|| {
                            let n = reads.get();
                            reads.set(n + 1);
                            let mut observed = host();
                            if n == 1 {
                                observed.installation_generation = NonZeroU64::new(6).unwrap();
                            }
                            Ok(Some(observed))
                        }),
                        Err(Error::Rejected)
                    );
                    assert_eq!(reads.get(), 2);
                    println!("zone-v2-native-confirmed-and-rotated-installation-rejected");
                }
                "zone-v2-after-restart" => {
                    check(118, &|| Ok(Some(host())))?;
                    let allowed = Cell::new(true);
                    assert_eq!(
                        store.check_installed_v2_while(
                            [[122; 16], [123; 16]],
                            [[124; 16], [125; 16]],
                            &pin,
                            installation_generation,
                            &|| allowed.get(),
                            || {
                                allowed.set(false);
                                Ok(Some(host()))
                            },
                        ),
                        Err(Error::Rejected)
                    );
                    println!("zone-v2-native-restart-confirmed-and-revocation-rejected");
                }
                _ => {
                    assert_eq!(
                        check(126, &|| panic!("retired zone must not read host metadata")),
                        Err(Error::Rejected)
                    );
                    println!("zone-v2-native-retirement-denied-before-host-read");
                }
            }
        }
        "zone-retire" => {
            let existing = store
                .read([69; 16], [70; 16], &zone.key)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(existing.active_zone(), Some(&zone));
            assert_eq!(existing.revision(), 1);
            let other_handle = Registry::open(zone.key.tenant.clone(), endpoint)?;
            assert_eq!(other_handle.retire([71; 16], &existing), Err(Error::Scope));
            store.retire([72; 16], &existing)?;
            assert_eq!(
                store.observe_retirement_while(
                    [[160; 16], [161; 16]],
                    [[69; 16], [70; 16]],
                    [72; 16],
                    &existing,
                    &|| true,
                )?,
                horizon_store::zone::RetirementObservation::ExactTombstone
            );
            assert_eq!(store.retire([73; 16], &existing), Err(Error::Rejected));
            let retired = store
                .read([74; 16], [75; 16], &zone.key)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(retired.active_zone(), None);
            assert_eq!(retired.revision(), 2);
            assert_eq!(store.retire([76; 16], &retired), Err(Error::Withdrawn));
            assert_eq!(
                store.register([77; 16], row.saturating_add(1), &zone),
                Err(Error::Rejected)
            );
            zone.key.zone = n("EU3");
            zone.mini_id = n("mini-unused");
            assert_eq!(
                store.register([78; 16], row.saturating_add(1), &zone),
                Err(Error::Rejected)
            );
            println!("zone-restart-read-retire-stale-and-reassignment-denied");
        }
        _ => return Err(Error::InvalidManifest),
    }
    Ok(())
}

fn intent_run(action: &str, endpoint: &str, service: ServiceKey) -> Result<(), Error> {
    use horizon_core::advisory::RecordedIntent;
    use horizon_store::intent::Intents;
    let n = |s| Name::parse(s).unwrap();
    let mut dest = service.app.zone.clone();
    dest.zone = n("EU2");
    let mut r = RecordedIntent {
        binding: IntentBinding {
            scope: OperationScope {
                service,
                destination: dest,
                operation: OperationName::parse("GET /items").unwrap(),
                worker_class: WorkerClass::Transport,
            },
            intent_nonce: [21; 16],
            payload_sha256: [22; 32],
            catalogue_revision: 1,
            grant_revision: 2,
            workflow_revision: 3,
            worker: n("worker-a"),
        },
        app_key: [23; 32],
        created_at_seconds: 191,
        payload_bytes: 16,
        eligible: true,
    };
    let tenant = n(if action == "intent-other-rack" {
        "tenant-b"
    } else {
        "tenant-a"
    });
    let store = Intents::open(tenant, endpoint)?;
    let row = NonZeroU64::new(120).unwrap();
    match action {
        "intent-enrollment" => println!("intent-native-private-table-shape"),
        "intent-id-boundary" => {
            assert_eq!(store.record([0; 16], row, &r), Err(Error::Rejected));
            let b = &r.binding;
            for (locate, read) in invalid_read_id_pairs() {
                assert!(matches!(
                    store.load(locate, read, &b.scope.service.app, b.intent_nonce),
                    Err(Error::Rejected)
                ));
            }
            for (submission, reads) in [
                ([0; 16], [[1; 16], [2; 16]]),
                ([1; 16], [[1; 16], [2; 16]]),
                ([1; 16], [[2; 16], [1; 16]]),
                ([1; 16], [[2; 16], [2; 16]]),
            ] {
                assert_eq!(
                    store.reconcile_while(submission, reads, &r, &|| true),
                    Err(Error::Rejected)
                );
            }
            assert_eq!(
                store.reconcile_while([3; 16], [[4; 16], [5; 16]], &r, &|| false),
                Err(Error::Rejected)
            );
            let mut foreign = r;
            foreign.binding.scope.destination.tenant = n("tenant-b");
            assert_eq!(
                store.reconcile_while([6; 16], [[7; 16], [8; 16]], &foreign, &|| true),
                Err(Error::Scope)
            );
            println!("intent-invalid-native-ids-and-reconciliation-denials-before-io");
        }
        "intent-insert" => {
            let bound = r.binding.scope.destination.tenant.clone();
            r.binding.scope.destination.tenant = n("tenant-b");
            assert_eq!(store.record([81; 16], row, &r), Err(Error::Scope));
            r.binding.scope.destination.tenant = bound;
            store.record([82; 16], row, &r)?;
            r.binding.grant_revision += 1;
            assert_eq!(
                store.record([83; 16], row.saturating_add(1), &r),
                Err(Error::Rejected)
            );
            println!("intent-other-destination-and-duplicate-nonce-denied");
        }
        "intent-restart" => {
            let app = &r.binding.scope.service.app;
            let returned = store
                .load([84; 16], [85; 16], app, r.binding.intent_nonce)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(returned.binding, r.binding);
            assert_eq!(returned.app_key, r.app_key);
            assert_eq!(returned.created_at_seconds, r.created_at_seconds);
            assert_eq!(returned.payload_bytes, r.payload_bytes);
            assert!(returned.eligible);
            let mut other_app = app.clone();
            other_app.deployment = n("two");
            assert!(store
                .load([86; 16], [87; 16], &other_app, r.binding.intent_nonce)?
                .is_none());
            println!("intent-restart-exact-binding-and-other-deployment-missing");
        }
        "intent-other-rack" => {
            let app = &mut r.binding.scope.service.app;
            let nonce = r.binding.intent_nonce;
            assert!(matches!(
                store.load([88; 16], [89; 16], app, nonce),
                Err(Error::Scope)
            ));
            app.zone.tenant = n("tenant-b");
            assert!(store.load([90; 16], [91; 16], app, nonce)?.is_none());
            let view = Session::open(endpoint)
                .and_then(|s| s.bind(horizon_store::intent::TABLE))
                .map_err(|_| Error::Unavailable)?;
            assert_eq!(
                view.read([92; 16], row.get(), &[0])
                    .map_err(|_| Error::Unavailable)?,
                Outcome::Missing
            );
            println!("intent-other-rack-row-not-visible");
        }
        _ => return Err(Error::InvalidManifest),
    }
    Ok(())
}

fn evidence_run(action: &str, endpoint: &str, zone: ZoneKey) -> Result<(), Error> {
    use horizon_store::{
        evidence::{Binding, Ledger, Observation},
        nonce::ReceiptState,
    };
    let binding = Binding {
        zone,
        sentinel_tenant: [1; 16],
        node: [2; 16],
        verifying_key: [3; 32],
        generation: 1,
    };
    let ledger = Ledger::open(
        binding.zone.tenant.clone(),
        binding.sentinel_tenant,
        endpoint,
    )?;
    let node = NonZeroU64::new(201).unwrap();
    let mut obs = Observation {
        signer: binding.clone(),
        sequence: 1,
        nonce: [4; 16],
        observed_unix_ms: 1_000,
        signature: [5; 64],
    };
    let some = |v: Option<_>| v.ok_or(Error::UnexpectedReply);
    match action {
        "evidence-enrollment" => println!("evidence-native-private-table-shape"),
        "evidence-id-boundary" => {
            assert_eq!(
                ledger.register([0; 16], node, &binding),
                Err(Error::Rejected)
            );
            for (locate, read) in invalid_read_id_pairs() {
                assert!(matches!(
                    ledger.checkpoint(locate, read, &binding),
                    Err(Error::Rejected)
                ));
                assert_eq!(ledger.inspect(locate, read, &obs), Err(Error::Rejected));
            }
            println!("evidence-invalid-native-ids-denied-before-io");
        }
        "evidence-insert" => {
            ledger.register([101; 16], node, &binding)?;
            let p = some(ledger.checkpoint([102; 16], [103; 16], &binding)?)?;
            assert_eq!(p.sequence(), 0);
            ledger.record_verified([104; 16], node.saturating_add(1), &p, &obs)?;
            let first = some(ledger.checkpoint([105; 16], [106; 16], &binding)?)?;
            obs.sequence = 2;
            assert_eq!(
                ledger.record_verified([107; 16], node.saturating_add(2), &first, &obs),
                Err(Error::Rejected)
            );
            let after = some(ledger.checkpoint([108; 16], [109; 16], &binding)?)?;
            assert_eq!(after.sequence(), 1);
            obs.nonce = [6; 16];
            assert_eq!(
                ledger.record_verified([110; 16], node.saturating_add(2), &p, &obs),
                Err(Error::Rejected)
            );
            assert_eq!(
                ledger.inspect([111; 16], [112; 16], &obs)?,
                ReceiptState::NotFound
            );
            println!("evidence-nonce-conflict-or-stale-cas-rolls-back-both-rows");
        }
        "evidence-restart" => {
            let first = some(ledger.checkpoint([113; 16], [114; 16], &binding)?)?;
            assert_eq!(first.sequence(), 1);
            assert_eq!(
                ledger.inspect([115; 16], [116; 16], &obs)?,
                ReceiptState::Exact
            );
            obs.signature = [9; 64];
            assert_eq!(
                ledger.inspect([117; 16], [118; 16], &obs)?,
                ReceiptState::Conflicting
            );
            ledger.revoke([119; 16], &first)?;
            obs.sequence = 2;
            obs.nonce = [7; 16];
            assert_eq!(
                ledger.record_verified([120; 16], node.saturating_add(3), &first, &obs),
                Err(Error::Rejected)
            );
            let revoked = some(ledger.checkpoint([121; 16], [122; 16], &binding)?)?;
            assert!(!revoked.active());
            assert_eq!(
                ledger.record_verified([123; 16], node.saturating_add(3), &revoked, &obs),
                Err(Error::Withdrawn)
            );
            println!("evidence-restart-receipt-reconciliation-and-revocation-cas");
        }
        _ => return Err(Error::InvalidManifest),
    }
    Ok(())
}

fn preflight_run(action: &str, endpoint: &str, service: ServiceKey) -> Result<(), Error> {
    use horizon_store::nonce::fenced::Fence;
    let n = |s| Name::parse(s).unwrap();
    let destination = service.app.zone.clone();
    let mut binding = IntentBinding {
        scope: OperationScope {
            service,
            destination: destination.clone(),
            operation: OperationName::parse("GET /items").unwrap(),
            worker_class: WorkerClass::Transport,
        },
        intent_nonce: [4; 16],
        payload_sha256: [5; 32],
        catalogue_revision: 2,
        grant_revision: 3,
        workflow_revision: 4,
        worker: n("worker-a"),
    };
    let store = Fence::open(destination.tenant.clone(), endpoint)?;
    let root = NonZeroU64::new(220).unwrap();
    fn receipt(binding: &IntentBinding) -> Receipt<'_> {
        Receipt {
            admission_nonce: [7; 16],
            intent: binding,
            application_key: [8; 32],
            region_key: [9; 32],
            admitted_at_seconds: 112,
            decision: RecordedDecision::PolicyEligibleAdvisory,
        }
    }
    match action {
        "preflight-enrollment" => println!("preflight-native-private-table-shape"),
        "preflight-id-boundary" => {
            use horizon_store::nonce::fenced::PolicyStamp;
            let stamp = PolicyStamp {
                revision: NonZeroU64::MIN,
                fingerprint: [10; 32],
            };
            assert_eq!(
                store.provision([0; 16], root, &destination),
                Err(Error::Rejected)
            );
            for (locate, read) in [([0; 16], [3; 16]), ([3; 16], [0; 16]), ([3; 16], [3; 16])] {
                assert_eq!(store.load(locate, read, &destination), Err(Error::Rejected));
                assert_eq!(
                    store.inspect(locate, read, stamp, &receipt(&binding)),
                    Err(Error::Rejected)
                );
            }
            println!("preflight-invalid-native-ids-denied-before-io");
        }
        "preflight-record" => {
            store.provision([124; 16], root, &destination)?;
            let blocked = store
                .load([125; 16], [126; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(blocked.active_stamp(), None);
            store.publish([127; 16], &blocked, Some([10; 32]))?;
            let active = store
                .load([128; 16], [129; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            let stamp = active.active_stamp().ok_or(Error::UnexpectedReply)?;
            assert_eq!(stamp.revision.get(), 2);
            store.publish([130; 16], &active, Some([11; 32]))?;
            assert_eq!(
                store.record_checked(
                    [131; 16],
                    root.saturating_add(1),
                    &active,
                    stamp,
                    &receipt(&binding)
                ),
                Err(Error::Rejected)
            );
            assert_eq!(
                store.inspect([132; 16], [133; 16], stamp, &receipt(&binding))?,
                ReceiptState::NotFound
            );
            let fresh = store
                .load([134; 16], [135; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            let next = fresh.active_stamp().ok_or(Error::UnexpectedReply)?;
            assert_eq!(next.revision.get(), 3);
            store.record_checked(
                [136; 16],
                root.saturating_add(1),
                &fresh,
                next,
                &receipt(&binding),
            )?;
            println!("preflight-stale-policy-cas-does-not-insert-receipt");
        }
        "preflight-restart" => {
            let saved = store
                .load([137; 16], [138; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            let stamp = saved.active_stamp().ok_or(Error::UnexpectedReply)?;
            assert_eq!(
                store.inspect([139; 16], [140; 16], stamp, &receipt(&binding))?,
                ReceiptState::Exact
            );
            store.publish([141; 16], &saved, Some([12; 32]))?;
            let changed = store
                .load([142; 16], [143; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            let next = changed.active_stamp().ok_or(Error::UnexpectedReply)?;
            binding.intent_nonce[0] ^= 1;
            assert_eq!(
                store.record_checked(
                    [144; 16],
                    root.saturating_add(2),
                    &changed,
                    next,
                    &receipt(&binding)
                ),
                Err(Error::Rejected)
            );
            assert_eq!(
                store.inspect([145; 16], [146; 16], next, &receipt(&binding))?,
                ReceiptState::Conflicting
            );
            let current = store
                .load([147; 16], [148; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            assert_eq!(current.active_stamp(), Some(next));
            store.publish([149; 16], &current, None)?;
            let blocked = store
                .load([150; 16], [151; 16], &destination)?
                .ok_or(Error::UnexpectedReply)?;
            let mut new = receipt(&binding);
            new.admission_nonce[0] ^= 1;
            assert_eq!(
                store.record_checked([152; 16], root.saturating_add(2), &blocked, next, &new),
                Err(Error::Withdrawn)
            );
            println!("preflight-restart-duplicate-across-policy-revisions-and-blocked-denied");
        }
        _ => return Err(Error::InvalidManifest),
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Central Horizon native catalogue fixture: {error:?}");
        std::process::exit(1);
    }
}

fn invalid_read_id_pairs() -> [([u8; 16], [u8; 16]); 3] {
    [([0; 16], [1; 16]), ([1; 16], [0; 16]), ([2; 16], [2; 16])]
}
