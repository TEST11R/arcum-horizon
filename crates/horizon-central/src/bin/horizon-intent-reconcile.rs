#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use horizon_auth::Proofs;
    use horizon_central::{intent_input::read_private_intent, operator_plan::TrustedOperatorPlan};
    use horizon_store::intent::IntentObservation;
    use std::{
        env,
        io::{self, IsTerminal, Read},
        path::Path,
        process::ExitCode,
    };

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
