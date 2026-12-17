//! v3.7 regional service preflight, as a non-executing policy kernel.
//!
//! This is not a listener, identity verifier, nonce store or transport. A positive
//! result must not leave Central until a future authenticated adapter atomically
//! consumes the regional nonce against the same authoritative SSDB snapshot.
use crate::catalogue::{Name, Protocol, ServiceKey, ZoneKey};
use std::collections::BTreeSet;

const MAX_REVISION: u64 = i64::MAX as u64;
/// Maximum application intent body size in bytes.
pub const MAX_PAYLOAD: u32 = 65_536;
const CLOCK_SKEW: u64 = 5;
const INTENT_TTL: u64 = 45;

/// Historical operation selector; HTTP methods and paths may include spaces and slashes.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct OperationName(String);

impl OperationName {
    pub fn parse(value: &str) -> Option<Self> {
        let first = value.as_bytes().first()?;
        (value.len() <= 160
            && first.is_ascii_alphabetic()
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b':' | b'/' | b'+' | b' ' | b'-')
            }))
        .then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Operational classes in v3.7, not the five workload ranks or access grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerClass {
    Transport,
    Passenger,
    PassengerPlus,
    Shield,
    ActionMcp,
    Custom,
}

impl WorkerClass {
    fn supports(self, protocol: Protocol) -> bool {
        match protocol {
            Protocol::Http => matches!(
                self,
                Self::Transport
                    | Self::Passenger
                    | Self::PassengerPlus
                    | Self::Shield
                    | Self::Custom
            ),
            Protocol::Mcp => matches!(self, Self::ActionMcp | Self::Custom),
            Protocol::Custom => self == Self::Custom,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationScope {
    pub service: ServiceKey,
    pub destination: ZoneKey,
    pub operation: OperationName,
    pub worker_class: WorkerClass,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentBinding {
    pub scope: OperationScope,
    pub intent_nonce: [u8; 16],
    pub payload_sha256: [u8; 32],
    pub catalogue_revision: u64,
    pub grant_revision: u64,
    pub workflow_revision: u64,
    pub worker: Name,
}

impl IntentBinding {
    /// Validate identifiers that must agree across advisory and native records.
    /// This establishes shape only, never identity, freshness or permission.
    pub fn check_shape(&self) -> Result<(), Denial> {
        if self.scope.service.app.zone.tenant != self.scope.destination.tenant {
            return Err(Denial::WrongTenant);
        }
        if [
            self.catalogue_revision,
            self.grant_revision,
            self.workflow_revision,
        ]
        .into_iter()
        .any(|revision| !(1..=MAX_REVISION).contains(&revision))
        {
            return Err(Denial::InvalidRevision);
        }
        if self.intent_nonce == [0; 16] || self.payload_sha256 == [0; 32] {
            return Err(Denial::IntentBinding);
        }
        Ok(())
    }
}

pub struct RecordedIntent {
    pub binding: IntentBinding,
    pub app_key: [u8; 32],
    pub created_at_seconds: u64,
    pub payload_bytes: u32,
    pub eligible: bool,
}

impl RecordedIntent {
    pub fn expires_before(&self) -> Result<u64, Denial> {
        self.created_at_seconds
            .checked_add(INTENT_TTL)
            .ok_or(Denial::IntentTime)
    }

    /// Validate durable values without promoting an ineligible intent.
    /// Historic invalid values cannot become current session or clock facts.
    pub fn check_shape(&self) -> Result<(), Denial> {
        self.binding.check_shape()?;
        if self.app_key == [0; 32] {
            return Err(Denial::ApplicationIdentity);
        }
        if !(1..=i64::MAX as u64).contains(&self.created_at_seconds) {
            return Err(Denial::IntentTime);
        }
        if self.payload_bytes > MAX_PAYLOAD {
            return Err(Denial::ServiceChanged);
        }
        Ok(())
    }
}

pub struct CurrentService<'a> {
    pub key: &'a ServiceKey,
    pub operations: &'a BTreeSet<OperationName>,
    pub protocol: Protocol,
    pub revision: u64,
    pub max_payload_bytes: u32,
}

/// Exact metadata selector for a versioned service-directory entry.
#[derive(Clone, Copy, Debug)]
pub struct OperationSelection<'a> {
    pub key: &'a ServiceKey,
    pub operation: &'a OperationName,
    pub protocol: Protocol,
    pub revision: u64,
    pub payload_bytes: u32,
}

impl OperationSelection<'_> {
    pub fn is_well_formed(&self) -> bool {
        (1..=MAX_REVISION).contains(&self.revision) && self.payload_bytes <= MAX_PAYLOAD
    }
}

impl CurrentService<'_> {
    /// Exact equality of independently observed active service definitions.
    /// A matching revision alone never substitutes for matching contents.
    pub fn same_definition(&self, other: &Self) -> bool {
        self.key == other.key
            && self.protocol == other.protocol
            && self.operations == other.operations
            && self.revision == other.revision
            && self.max_payload_bytes == other.max_payload_bytes
    }

    /// A match is only a metadata fact, never an operation grant, worker
    /// selection, payload inspection, or admission to a destination.
    pub fn lists(&self, request: &OperationSelection<'_>) -> bool {
        request.is_well_formed()
            && self.key == request.key
            && self.revision == request.revision
            && self.protocol == request.protocol
            && self.operations.contains(request.operation)
            && (64..=MAX_PAYLOAD).contains(&self.max_payload_bytes)
            && request.payload_bytes <= self.max_payload_bytes
    }
}

pub struct CurrentGrant<'a> {
    pub scope: &'a OperationScope,
    pub revision: u64,
    pub active: bool,
}

pub struct CurrentWorker<'a> {
    pub scope: &'a OperationScope,
    pub workflow_revision: u64,
    pub worker: &'a Name,
    pub ready: bool,
}

pub struct RegionalSnapshot<'a> {
    pub current_app_key: Option<[u8; 32]>,
    pub destination: &'a ZoneKey,
    pub current_region_key: Option<[u8; 32]>,
    pub intent: Option<&'a RecordedIntent>,
    pub service: Option<CurrentService<'a>>,
    pub grant: Option<CurrentGrant<'a>>,
    pub worker: Option<CurrentWorker<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongTenant,
    InvalidRevision,
    RegionalIdentity,
    ApplicationIdentity,
    MissingOrLegacyIntent,
    IntentBinding,
    IntentTime,
    ServiceChanged,
    GrantChanged,
    WorkerChanged,
    /// The exact current binding matched, but the worker is explicitly not ready.
    WorkerNotReady,
}

/// Policy-only marker. It carries neither a ticket nor execution authority.
#[derive(Debug, Eq, PartialEq)]
pub struct Advisory {
    _private: (),
}

/// Convenience projection for existing positive-advisory-only callers.
/// A matching worker that is explicitly not ready still fails closed.
pub fn evaluate(
    request: &IntentBinding,
    session_region_key: [u8; 32],
    current: RegionalSnapshot<'_>,
    now_seconds: u64,
) -> Result<Advisory, Denial> {
    evaluate_policy(request, session_region_key, current, now_seconds).map_err(|denial| {
        if denial == Denial::WorkerNotReady {
            Denial::WorkerChanged
        } else {
            denial
        }
    })
}

/// Preserve the archived v3.7 distinction between a rejected request and
/// the negative result of evaluating a currently bound worker. The snapshot
/// and session key are not authenticated here. Never persist or disclose
/// either outcome without a trusted producer and the same-policy nonce CAS.
pub fn evaluate_policy(
    request: &IntentBinding,
    session_region_key: [u8; 32],
    current: RegionalSnapshot<'_>,
    now_seconds: u64,
) -> Result<Advisory, Denial> {
    let scope = &request.scope;
    request.check_shape()?;
    if session_region_key == [0; 32]
        || current.destination != &scope.destination
        || current.current_region_key != Some(session_region_key)
    {
        return Err(Denial::RegionalIdentity);
    }
    let app_key = current
        .current_app_key
        .filter(|key| *key != [0; 32])
        .ok_or(Denial::ApplicationIdentity)?;
    let intent = current
        .intent
        .filter(|i| i.eligible)
        .ok_or(Denial::MissingOrLegacyIntent)?;
    if intent.app_key != app_key || &intent.binding != request {
        return Err(Denial::IntentBinding);
    }
    intent.check_shape()?;
    let end = intent.expires_before()?;
    if now_seconds == 0
        || now_seconds < intent.created_at_seconds.saturating_sub(CLOCK_SKEW)
        || now_seconds >= end
    {
        return Err(Denial::IntentTime);
    }
    let service = current.service.ok_or(Denial::ServiceChanged)?;
    if !scope.worker_class.supports(service.protocol)
        || !service.lists(&OperationSelection {
            key: &scope.service,
            operation: &scope.operation,
            protocol: service.protocol,
            revision: request.catalogue_revision,
            payload_bytes: intent.payload_bytes,
        })
    {
        return Err(Denial::ServiceChanged);
    }
    let grant = current.grant.ok_or(Denial::GrantChanged)?;
    if grant.scope != scope || grant.revision != request.grant_revision || !grant.active {
        return Err(Denial::GrantChanged);
    }
    let worker = current.worker.ok_or(Denial::WorkerChanged)?;
    if worker.scope != scope
        || worker.workflow_revision != request.workflow_revision
        || worker.worker != &request.worker
    {
        return Err(Denial::WorkerChanged);
    }
    if !worker.ready {
        return Err(Denial::WorkerNotReady);
    }
    Ok(Advisory { _private: () })
}
