#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use horizon_auth::Proofs;
    use horizon_central::{
        intent_input::{hex, number, read_private_intent},
        intent_recovery::{IntentRecovery, LocatorState},
        operator_plan::TrustedOperatorPlan,
    };
    use horizon_store::intent::IntentObservation;
    use std::{
        env,
        io::{self, IsTerminal, Read},
        path::Path,
        process::ExitCode,
    };

    const INVENTORY_USAGE: &str = "usage: horizon-intent-reconcile --local-inventory PRIVATE_RECOVERY_DIRECTORY [AFTER_NONCE_HEX|-] [LIMIT]";

    fn encode_hex<const N: usize>(bytes: [u8; N]) -> String {
        bytes.map(|byte| format!("{byte:02x}")).join("")
    }

    fn inventory(args: &[std::ffi::OsString]) -> ExitCode {
        let usage = || {
            eprintln!("{INVENTORY_USAGE}");
            ExitCode::from(2)
        };
        let [directory, rest @ ..] = args else {
            return usage();
        };
        let after = match rest.first().map(|v| v.to_str()) {
            None | Some(Some("-")) => None,
            Some(Some(v)) => match hex::<16>(v) {
                Some(nonce) if nonce != [0; 16] => Some(nonce),
                _ => return usage(),
            },
            _ => return usage(),
        };
        let limit = match rest.get(1) {
            None => 32,
            Some(raw) => match raw
                .to_str()
                .and_then(number)
                .and_then(|v| usize::try_from(v).ok())
            {
                Some(limit)
                    if (1..=horizon_central::intent_recovery::MAX_INVENTORY_PAGE)
                        .contains(&limit) =>
                {
                    limit
                }
                _ => return usage(),
            },
        };
        if rest.len() > 2 {
            return usage();
        }
        let page = IntentRecovery::open(Path::new(directory))
            .and_then(|recovery| recovery.inventory(after, limit));
        let Ok(page) = page else {
            eprintln!("LOCAL_RECOVERY_INVENTORY_REFUSED");
            return ExitCode::from(4);
        };
        println!("LOCAL_RECOVERY_ONLY\tNONCE\tDIGEST");
        for entry in page.entries {
            let nonce = encode_hex(entry.nonce);
            match entry.state {
                LocatorState::Reserved { digest } => {
                    println!("LOCAL_LOCATOR\t{nonce}\t{}", encode_hex(digest));
                }
                LocatorState::Unreadable => println!("UNREADABLE_LOCATOR\t{nonce}\t-"),
            }
        }
        if let Some(next) = page.next_after {
            println!("NEXT_AFTER\t{}", encode_hex(next));
        }
        ExitCode::SUCCESS
    }

    fn lookup(args: &[std::ffi::OsString]) -> ExitCode {
        let usage = || {
            eprintln!(
                "usage: horizon-intent-reconcile --local-locator PRIVATE_RECOVERY_DIRECTORY NONCE_HEX [--expect-digest DIGEST_HEX]"
            );
            ExitCode::from(2)
        };
        let (directory, raw, expected) = match args {
            [directory, raw] => (directory, raw, None),
            [directory, raw, flag, digest] if flag == "--expect-digest" => {
                let Some(digest) = digest.to_str().and_then(hex::<32>) else {
                    return usage();
                };
                (directory, raw, Some(digest))
            }
            _ => return usage(),
        };
        let Some(nonce) = raw.to_str().and_then(hex::<16>).filter(|id| *id != [0; 16]) else {
            return usage();
        };
        match IntentRecovery::open(Path::new(directory)).and_then(|r| r.lookup(nonce)) {
            Ok(Some(LocatorState::Reserved { digest })) => {
                if expected.is_some_and(|pin| pin != digest) {
                    eprintln!("LOCAL_LOCATOR_DIGEST_MISMATCH");
                    return ExitCode::from(5);
                }
                println!(
                    "LOCAL_LOCATOR\t{}\t{}",
                    encode_hex(nonce),
                    encode_hex(digest)
                );
                ExitCode::SUCCESS
            }
            Ok(None) => {
                eprintln!("LOCAL_LOCATOR_NOT_FOUND");
                ExitCode::from(3)
            }
            Ok(Some(LocatorState::Unreadable)) => {
                eprintln!("LOCAL_LOCATOR_UNREADABLE");
                ExitCode::from(4)
            }
            Err(_) => {
                eprintln!("LOCAL_LOCATOR_REFUSED");
                ExitCode::from(4)
            }
        }
    }

    const USAGE: &str = "usage: horizon-intent-reconcile PLAN AUTH_PROFILE SUBMISSION_PROFILE APPROVAL PRIVATE_PAYLOAD TENANT ORIGIN_ZONE APP DEPLOYMENT SERVICE DESTINATION_ZONE OPERATION WORKER_CLASS WORKER NONCE_HEX APP_PUBLIC_KEY_HEX CATALOGUE_REV GRANT_REV WORKFLOW_REV CREATED_AT < private-credentials";

    fn credentials(text: &str) -> Option<[&str; 3]> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let parts = [lines.next()?, lines.next()?, lines.next()?];
        if lines.next().is_some()
            || parts[1] == parts[2]
            || parts.iter().zip([512, 8192, 8192]).any(|(value, limit)| {
                value.is_empty()
                    || value.len() > limit
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
            })
        {
            return None;
        }
        Some(parts)
    }

    pub fn main() -> ExitCode {
        let args: Vec<_> = env::args_os().skip(1).take(21).collect();
        if args.first().is_some_and(|arg| arg == "--local-inventory") {
            return inventory(&args[1..]);
        }
        if args.first().is_some_and(|arg| arg == "--local-locator") {
            return lookup(&args[1..]);
        }
        let [plan, auth, submission, approval, payload, rest @ ..] = args.as_slice() else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        if rest.len() != 15 {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
        let refusal = || {
            eprintln!("HISTORICAL_INTENT_REFUSED");
            ExitCode::from(4)
        };
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return refusal();
        }
        let mut frame = String::new();
        const MAX: u64 = 512 + 8192 + 8192 + 3;
        if stdin
            .lock()
            .take(MAX + 1)
            .read_to_string(&mut frame)
            .is_err()
            || frame.len() as u64 > MAX
        {
            return refusal();
        }
        let Some([token, introspect, authorize]) = credentials(&frame) else {
            return refusal();
        };
        let Some(fields) = rest.iter().map(|s| s.to_str()).collect::<Option<Vec<_>>>() else {
            return refusal();
        };
        let Some(intent) = read_private_intent(&fields, Path::new(payload)) else {
            return refusal();
        };
        let Ok(trusted) = TrustedOperatorPlan::open(Path::new(plan)) else {
            return refusal();
        };
        match trusted.reconcile_application_submission(
            Path::new(auth),
            Path::new(submission),
            Path::new(approval),
            &intent,
            token,
            Proofs {
                introspect: Some(introspect),
                authorize: Some(authorize),
            },
        ) {
            Ok(IntentObservation::Exact) => {
                println!("HISTORICAL_INTENT_EXACT; NO REPLAY");
                ExitCode::SUCCESS
            }
            Ok(IntentObservation::NotObserved) => {
                println!("HISTORICAL_INTENT_NOT_OBSERVED; OUTCOME UNRESOLVED; NO REPLAY");
                ExitCode::from(5)
            }
            Ok(IntentObservation::Conflicting) => {
                println!("HISTORICAL_INTENT_CONFLICT; NO REPLAY");
                ExitCode::from(6)
            }
            Err(_) => refusal(),
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-intent-reconcile requires Linux");
    std::process::ExitCode::from(2)
}
