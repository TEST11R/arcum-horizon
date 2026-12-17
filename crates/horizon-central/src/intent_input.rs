//! Shared unsigned application input, not a transport, identity or grant.
use horizon_core::{
    advisory::{
        IntentBinding, OperationName, OperationScope, RecordedIntent, WorkerClass, MAX_PAYLOAD,
    },
    catalogue::{AppKey, Name, ServiceKey, ZoneKey},
};
use sha2::{Digest, Sha256};
use std::io::Read;

pub fn hex<const N: usize>(value: &str) -> Option<[u8; N]> {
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

pub fn number(value: &str) -> Option<u64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Parse the common 15 fields and hash no more than the existing payload cap.
/// The exact original body is never emitted by this function.
pub fn read_intent(args: &[&str], payload: impl Read) -> Option<RecordedIntent> {
    let [tenant, origin, app, deployment, service, destination, operation, class, worker, nonce, app_key, catalogue, grant, workflow, created] =
        args
    else {
        return None;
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
    let mut record = RecordedIntent {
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

    let mut buffer = Vec::new();
    payload
        .take(u64::from(MAX_PAYLOAD) + 1)
        .read_to_end(&mut buffer)
        .ok()?;
    if buffer.len() > MAX_PAYLOAD as usize {
        return None;
    }
    record.binding.payload_sha256 = Sha256::digest(&buffer).into();
    record.payload_bytes = buffer.len() as u32;
    record.check_shape().ok()?;
    Some(record)
}

/// Read a retained payload from a private file; never interpret its contents
/// as instructions or print them.
pub fn read_private_intent(args: &[&str], payload: &std::path::Path) -> Option<RecordedIntent> {
    read_intent(
        args,
        crate::components::open_operator_staging(payload).ok()?,
    )
}
