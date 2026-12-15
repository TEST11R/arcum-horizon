//! Lab-only proof of native Central Horizon catalogue row persistence.
use libssdb::client::{decode_scalars, Operation, Outcome, Scalar, ScalarRef, Session};
use std::{env, error::Error};

const ROW: u64 = 42;
const TEXT: [&str; 7] = [
    "tenant-a",
    "EU1",
    "shop",
    "primary",
    "items",
    "mcp",
    "items.read",
];

fn values(revision: i64) -> [ScalarRef<'static>; 8] {
    let [a, b, c, d, e, f, g] = TEXT;
    [
        ScalarRef::Text(a),
        ScalarRef::Text(b),
        ScalarRef::Text(c),
        ScalarRef::Text(d),
        ScalarRef::Text(e),
        ScalarRef::Text(f),
        ScalarRef::Text(g),
        ScalarRef::Integer(revision),
    ]
}

fn read(store: &Session, request: u8, expected_revision: i64) -> Result<u64, Box<dyn Error>> {
    let Outcome::Data { version, bytes } =
        store.read([request; 16], ROW, &[0, 1, 2, 3, 4, 5, 6, 7])?
    else {
        return Err("exact catalogue row missing".into());
    };
    let mut expected: Vec<_> = TEXT.iter().map(|s| Scalar::Text((*s).into())).collect();
    expected.push(Scalar::Integer(expected_revision));
    if decode_scalars(&bytes)? != expected {
        return Err("catalogue value mismatch".into());
    }
    Ok(version)
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let action = args.next().ok_or("action")?;
    let endpoint = args.next().ok_or("connection file")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let session = Session::open(endpoint)?.bind("horizoncatalogue")?;
    match action.as_str() {
        "create-update" => {
            session.insert([1; 16], ROW, &values(1))?;
            let first = read(&session, 2, 1)?;
            session.update([3; 16], ROW, first, &values(2))?;
            let outcome = session.submit(
                [4; 16],
                &Operation::Update {
                    row: ROW,
                    version: first,
                    values: &values(3),
                },
            );
            if !matches!(
                outcome,
                Ok(Outcome::Missing) | Err(libssdb::client::Error::Rejected)
            ) {
                return Err("stale update was not definitively denied".into());
            }
            let latest = read(&session, 5, 2)?;
            if latest <= first {
                return Err("row version did not advance".into());
            }
            println!("catalogue-create-update-stale-denied");
        }
        "restart-read" => {
            read(&session, 6, 2)?;
            println!("catalogue-restart-read-exact");
        }
        "cross-rack" => {
            if session.read([7; 16], ROW, &[0])? != Outcome::Missing {
                return Err("other RACK unexpectedly resolved owner row".into());
            }
            println!("catalogue-cross-rack-missing");
        }
        _ => return Err("invalid action".into()),
    }
    Ok(())
}
