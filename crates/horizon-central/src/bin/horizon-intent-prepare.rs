#![forbid(unsafe_code)]

// Non-listening producer for existing canonical signing and Auth inputs.
// It never reads a private signing key, connects to an issuer, or admits work.
#[cfg(target_os = "linux")]
mod linux {
    use horizon_auth::intent_record_resource;
    use horizon_central::{
        intent_input::{hex, number, read_intent},
        intent_signature::signing_payload,
        intent_writer::authorization_digest,
    };
    use horizon_store::{intent::intent_digest, nonce::fenced::PolicyStamp};
    use std::{
        env,
        io::{self, Write},
        num::NonZeroU64,
        process::ExitCode,
    };

    const USAGE: &str = "usage: horizon-intent-prepare (signing-bytes|auth-resource|intent-digest) TENANT ORIGIN_ZONE APP DEPLOYMENT SERVICE DESTINATION_ZONE OPERATION WORKER_CLASS WORKER NONCE_HEX APP_PUBLIC_KEY_HEX CATALOGUE_REV GRANT_REV WORKFLOW_REV CREATED_AT POLICY_REV POLICY_FINGERPRINT_HEX < payload";

    pub fn main() -> ExitCode {
        let args: Vec<_> = env::args_os().skip(1).take(19).collect();
        let Some(args) = args
            .iter()
            .map(|arg| arg.to_str())
            .collect::<Option<Vec<_>>>()
        else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        let [format, tenant, origin, app, deployment, service, destination, operation, class, worker, nonce, app_key, catalogue, grant, workflow, created, policy, fingerprint] =
            args.as_slice()
        else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        let Some(stamp) = number(policy)
            .and_then(NonZeroU64::new)
            .zip(hex(fingerprint))
            .map(|(revision, fingerprint)| PolicyStamp {
                revision,
                fingerprint,
            })
        else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        if !matches!(*format, "signing-bytes" | "auth-resource" | "intent-digest") {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
        let Some(record) = read_intent(
            &[
                *tenant,
                *origin,
                *app,
                *deployment,
                *service,
                *destination,
                *operation,
                *class,
                *worker,
                *nonce,
                *app_key,
                *catalogue,
                *grant,
                *workflow,
                *created,
            ],
            io::stdin().lock(),
        ) else {
            eprintln!("INTENT_PAYLOAD_REFUSED");
            return ExitCode::from(2);
        };

        let refused = || {
            eprintln!("INTENT_SHAPE_REFUSED");
            ExitCode::from(2)
        };
        let mut out = io::stdout().lock();
        let written = match *format {
            "signing-bytes" => {
                let Ok(bytes) = signing_payload(&record, stamp) else {
                    return refused();
                };
                out.write_all(&bytes)
            }
            "auth-resource" => {
                let Ok(digest) = authorization_digest(&record, stamp) else {
                    return refused();
                };
                let Ok(resource) = intent_record_resource(digest) else {
                    return refused();
                };
                writeln!(out, "{resource}")
            }
            "intent-digest" => {
                let Ok(digest) = intent_digest(&record) else {
                    return refused();
                };
                let text: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
                writeln!(out, "{text}")
            }
            _ => return refused(),
        };
        if written.and_then(|()| out.flush()).is_err() {
            eprintln!("INTENT_OUTPUT_FAILED");
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-intent-prepare requires Linux");
    std::process::ExitCode::from(2)
}
