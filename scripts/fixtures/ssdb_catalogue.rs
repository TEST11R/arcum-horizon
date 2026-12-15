//! Disposable Central catalogue round trip against the native store.
use horizon_core::advisory::{IntentBinding, OperationName, OperationScope, WorkerClass};
use horizon_core::catalogue::{AppKey, Name, Protocol, ServiceKey, ZoneKey};
use horizon_store::nonce::{Journal, Receipt, ReceiptState, RecordedDecision};
use horizon_store::{Error, Manifest, Store, TABLE};
use libssdb::client::{Outcome, ScalarRef, Session};
use std::{collections::BTreeSet, env, num::NonZeroU64};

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

fn main() {
    if let Err(error) = run() {
        eprintln!("Central Horizon native catalogue fixture: {error:?}");
        std::process::exit(1);
    }
}
