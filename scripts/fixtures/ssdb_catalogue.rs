//! Disposable Central catalogue round trip against the native store.
use horizon_core::advisory::OperationName;
use horizon_core::catalogue::{AppKey, Name, Protocol, ServiceKey, ZoneKey};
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

fn main() {
    if let Err(error) = run() {
        eprintln!("Central Horizon native catalogue fixture: {error:?}");
        std::process::exit(1);
    }
}
