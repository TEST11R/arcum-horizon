#![forbid(unsafe_code)]

// Non-listening producer for existing canonical signing and Auth inputs.
// It never reads a private signing key, connects to an issuer, or admits work.
#[cfg(target_os = "linux")]
mod linux {
    use horizon_auth::intent_record_resource;
    use horizon_central::{intent_signature::signing_payload, intent_writer::authorization_digest};
    use horizon_core::{
        advisory::{
            IntentBinding, OperationName, OperationScope, RecordedIntent, WorkerClass, MAX_PAYLOAD,
        },
        catalogue::{AppKey, Name, ServiceKey, ZoneKey},
    };
    use horizon_store::nonce::fenced::PolicyStamp;
    use sha2::{Digest, Sha256};
    use std::{
        env,
        io::{self, Read, Write},
        num::NonZeroU64,
        process::ExitCode,
    };

    const USAGE: &str = "usage: horizon-intent-prepare (signing-bytes|auth-resource) TENANT ORIGIN_ZONE APP DEPLOYMENT SERVICE DESTINATION_ZONE OPERATION WORKER_CLASS WORKER NONCE_HEX APP_PUBLIC_KEY_HEX CATALOGUE_REV GRANT_REV WORKFLOW_REV CREATED_AT POLICY_REV POLICY_FINGERPRINT_HEX < payload";

    fn hex<const N: usize>(value: &str) -> Option<[u8; N]> {
        let bytes = value.as_bytes();
        if bytes.len() != 2 * N {
            return None;
        }
        let digit = |b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut result = [0; N];
        for (target, pair) in result.iter_mut().zip(bytes.as_chunks::<2>().0) {
            *target = (digit(pair[0])? << 4) | digit(pair[1])?;
        }
        Some(result)
    }

    fn number(value: &str) -> Option<u64> {
        if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        value.parse().ok()
    }

    enum Format {
        SigningBytes,
        AuthResource,
    }

    fn request(args: &[&str]) -> Option<(Format, RecordedIntent, PolicyStamp)> {
        let [format, tenant, origin, app, deployment, service, destination, operation, class, worker, nonce, app_key, catalogue, grant, workflow, created, policy, fingerprint] =
            args
        else {
            return None;
        };
        let format = match *format {
            "signing-bytes" => Format::SigningBytes,
            "auth-resource" => Format::AuthResource,
            _ => return None,
        };
        let tenant = Name::parse(tenant).ok()?;
        let class = match *class {
            "transport" => WorkerClass::Transport,
            "passenger" => WorkerClass::Passenger,
            "passenger-plus" => WorkerClass::PassengerPlus,
            "shield" => WorkerClass::Shield,
            "action-mcp" => WorkerClass::ActionMcp,
            "custom" => WorkerClass::Custom,
            _ => return None,
        };
        let stamp = PolicyStamp {
            revision: NonZeroU64::new(number(policy)?)?,
            fingerprint: hex(fingerprint)?,
        };
        let record = RecordedIntent {
            binding: IntentBinding {
                scope: OperationScope {
                    service: ServiceKey {
                        app: AppKey {
                            zone: ZoneKey {
                                tenant: tenant.clone(),
                                zone: Name::parse(origin).ok()?,
                            },
                            app: Name::parse(app).ok()?,
                            deployment: Name::parse(deployment).ok()?,
                        },
                        service: Name::parse(service).ok()?,
                    },
                    destination: ZoneKey {
                        tenant,
                        zone: Name::parse(destination).ok()?,
                    },
                    operation: OperationName::parse(operation)?,
                    worker_class: class,
                },
                intent_nonce: hex(nonce)?,
                payload_sha256: [0; 32], // assigned from exact stdin before encoding
                catalogue_revision: number(catalogue)?,
                grant_revision: number(grant)?,
                workflow_revision: number(workflow)?,
                worker: Name::parse(worker).ok()?,
            },
            app_key: hex(app_key)?,
            created_at_seconds: number(created)?,
            payload_bytes: 0,
            eligible: true, // a request for eligibility, not an admission decision
        };
        Some((format, record, stamp))
    }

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
        let Some((format, mut record, stamp)) = request(&args) else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        let mut payload = Vec::new();
        if io::stdin()
            .lock()
            .take(u64::from(MAX_PAYLOAD) + 1)
            .read_to_end(&mut payload)
            .is_err()
            || payload.len() > MAX_PAYLOAD as usize
        {
            eprintln!("INTENT_PAYLOAD_REFUSED");
            return ExitCode::from(2);
        }
        record.binding.payload_sha256 = Sha256::digest(&payload).into();
        record.payload_bytes = payload.len() as u32;

        let refused = || {
            eprintln!("INTENT_SHAPE_REFUSED");
            ExitCode::from(2)
        };
        let mut out = io::stdout().lock();
        let written = match format {
            Format::SigningBytes => {
                let Ok(bytes) = signing_payload(&record, stamp) else {
                    return refused();
                };
                out.write_all(&bytes)
            }
            Format::AuthResource => {
                let Ok(digest) = authorization_digest(&record, stamp) else {
                    return refused();
                };
                let Ok(resource) = intent_record_resource(digest) else {
                    return refused();
                };
                writeln!(out, "{resource}")
            }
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
