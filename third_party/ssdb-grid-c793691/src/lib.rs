//! Client library for SSDB.
//!
//! Applications link `libssdb`. The database engine is a separate program.
//! This crate versions that boundary: a frozen v1 session stays byte-compatible,
//! and an opt-in contract negotiates a version interval plus capability bits.
//! The default build does not open sockets, hold keys, or execute queries.
//! The optional `client` feature speaks the existing frozen v1 session.
#![forbid(unsafe_code)]

pub const LIBRARY_VERSION: Version = Version {
    major: 0,
    minor: 1,
    patch: 0,
};

/// Ordinary server hello. Negotiating clients still require this exact prefix.
pub const FROZEN_HELLO: &[u8; 5] = b"NSOU\x01";

/// Reserved first length. A frozen v1 client never sends it.
pub const NEGOTIATION_MARKER: u32 = u32::MAX;
pub const OFFER_LEN: usize = 20;
pub const SELECTION_LEN: usize = 10;

pub const CONTRACT_V1: u16 = 1;
pub const CONTRACT_V2: u16 = 2;
pub const READ: u64 = 1;
pub const MUTATE: u64 = 1 << 1;
pub const FILTER: u64 = 1 << 2;
pub const RELATION: u64 = 1 << 3;
pub const TRAVERSE: u64 = 1 << 4;
pub const ATOMIC_BATCH: u64 = 1 << 5;
pub const INTEGER_RANGE: u64 = 1 << 6;
pub const PROJECTION_PAGE: u64 = 1 << 7;
pub const KNOWN_V1: u64 = READ | MUTATE | FILTER | RELATION | TRAVERSE | ATOMIC_BATCH;
pub const KNOWN_V2: u64 = KNOWN_V1 | INTEGER_RANGE | PROJECTION_PAGE;

const IMPLEMENTED_MIN: u16 = CONTRACT_V1;
const IMPLEMENTED_MAX: u16 = CONTRACT_V2;

/// Language-neutral copy of the same constants. Other drivers should follow it.
pub const CATALOG: &str = include_str!("../compat/catalog.json");

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl Version {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// `0.y` upgrades stay inside the same minor. From `1.0`, a major matches
    /// and the numeric version must be greater or equal.
    pub fn satisfies(self, minimum: Version) -> bool {
        if self.major != minimum.major {
            return false;
        }
        if self.major == 0 {
            return self.minor == minimum.minor && self.patch >= minimum.patch;
        }
        (self.minor, self.patch) >= (minimum.minor, minimum.patch)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractRange {
    pub minimum: u16,
    pub maximum: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offer {
    pub minimum: u16,
    pub maximum: u16,
    pub required: u64,
    pub optional: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    pub version: u16,
    pub features: u64,
}

/// What one application build is willing to run.
#[derive(Clone, Copy)]
pub struct AppTarget<'a> {
    pub name: &'a str,
    pub minimum_library: Version,
    pub contract: ContractRange,
    pub required: u64,
    pub optional: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradePlan {
    pub library: Version,
    pub offer: Offer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeError {
    LibraryTooOld,
    ContractUnavailable,
    InvalidOffer,
    EngineRejected,
    FrozenOnly,
}

/// This build still speaks the unchanged v1 session.
pub const fn supports_frozen_v1() -> bool {
    true
}

pub fn plan(app: AppTarget<'_>) -> Result<UpgradePlan, UpgradeError> {
    if app.name.is_empty() || !LIBRARY_VERSION.satisfies(app.minimum_library) {
        return Err(UpgradeError::LibraryTooOld);
    }
    if app.contract.minimum == 0
        || app.contract.minimum > app.contract.maximum
        || app.contract.minimum < IMPLEMENTED_MIN
        || app.contract.maximum > IMPLEMENTED_MAX
    {
        return Err(UpgradeError::ContractUnavailable);
    }
    let offer = Offer {
        minimum: app.contract.minimum,
        maximum: app.contract.maximum,
        required: app.required,
        optional: app.optional,
    };
    offer.check()?;
    let known = if offer.maximum >= CONTRACT_V2 {
        KNOWN_V2
    } else {
        KNOWN_V1
    };
    if offer.required & !known != 0 || offer.optional & !known != 0 {
        return Err(UpgradeError::ContractUnavailable);
    }
    Ok(UpgradePlan {
        library: LIBRARY_VERSION,
        offer,
    })
}

impl Offer {
    fn check(self) -> Result<(), UpgradeError> {
        if self.minimum == 0
            || self.minimum > self.maximum
            || self.required & self.optional != 0
            || self.required | self.optional == 0
        {
            return Err(UpgradeError::InvalidOffer);
        }
        Ok(())
    }

    pub fn encode(self) -> Result<[u8; OFFER_LEN], UpgradeError> {
        self.check()?;
        Ok(write_offer(
            self.minimum,
            self.maximum,
            self.required,
            self.optional,
        ))
    }
}

impl UpgradePlan {
    pub fn encode_offer(self) -> [u8; OFFER_LEN] {
        self.offer.encode().expect("plan offers are valid")
    }

    /// Engine bytes are accepted only when every required bit survived.
    /// Optional bits may be absent. There is no fallback to a frozen session.
    pub fn accept_selection(self, bytes: &[u8]) -> Result<Selection, UpgradeError> {
        let bytes: &[u8; SELECTION_LEN] =
            bytes.try_into().map_err(|_| UpgradeError::EngineRejected)?;
        if bytes == &[0; SELECTION_LEN] {
            return Err(UpgradeError::EngineRejected);
        }
        let selected = Selection {
            version: u16::from_be_bytes(bytes[..2].try_into().unwrap()),
            features: u64::from_be_bytes(bytes[2..].try_into().unwrap()),
        };
        self.offer.check()?;
        let known = self.offer.required | self.offer.optional;
        let version_known = if selected.version <= CONTRACT_V1 {
            KNOWN_V1
        } else {
            KNOWN_V2
        };
        if !(self.offer.minimum..=self.offer.maximum).contains(&selected.version)
            || selected.version < IMPLEMENTED_MIN
            || selected.version > IMPLEMENTED_MAX
            || selected.features == 0
            || selected.features & !known != 0
            || selected.features & !version_known != 0
            || selected.features & self.offer.required != self.offer.required
        {
            return Err(UpgradeError::EngineRejected);
        }
        Ok(selected)
    }
}

/// Same selection rule the engine documents. Useful for an application test double.
pub fn select_as_engine(enabled: u64, offer: Offer) -> Result<Selection, UpgradeError> {
    if enabled == 0 || enabled & !KNOWN_V2 != 0 {
        return Err(UpgradeError::InvalidOffer);
    }
    offer.check()?;
    let version = if offer.minimum > CONTRACT_V2 || offer.maximum < CONTRACT_V1 {
        return Err(UpgradeError::EngineRejected);
    } else if offer.minimum > CONTRACT_V1
        || ((offer.required | offer.optional) & !KNOWN_V1 & KNOWN_V2 != 0
            && offer.maximum >= CONTRACT_V2)
    {
        if offer.maximum < CONTRACT_V2 {
            return Err(UpgradeError::EngineRejected);
        }
        CONTRACT_V2
    } else if !(offer.minimum..=offer.maximum).contains(&CONTRACT_V1) {
        return Err(UpgradeError::EngineRejected);
    } else {
        CONTRACT_V1
    };
    let known = if version == CONTRACT_V2 {
        KNOWN_V2
    } else {
        KNOWN_V1
    };
    let features = enabled & known & (offer.required | offer.optional);
    let selected = Selection { version, features };
    if !(offer.minimum..=offer.maximum).contains(&version)
        || features == 0
        || features & offer.required != offer.required
    {
        return Err(UpgradeError::EngineRejected);
    }
    Ok(selected)
}

pub fn selection_bytes(selection: Selection) -> [u8; SELECTION_LEN] {
    let mut bytes = [0; SELECTION_LEN];
    bytes[..2].copy_from_slice(&selection.version.to_be_bytes());
    bytes[2..].copy_from_slice(&selection.features.to_be_bytes());
    bytes
}

/// A later library line is usable only when it satisfies the app's minimum.
pub fn review_upgrade(app_minimum: Version, candidate: Version) -> Result<(), UpgradeError> {
    if candidate.satisfies(app_minimum) {
        Ok(())
    } else {
        Err(UpgradeError::LibraryTooOld)
    }
}

pub fn require_frozen_v1() -> Result<(), UpgradeError> {
    if supports_frozen_v1() {
        Ok(())
    } else {
        Err(UpgradeError::FrozenOnly)
    }
}

/// Canonical offer layout. Callers that need a valid offer still use [`Offer::encode`].
pub fn write_offer(minimum: u16, maximum: u16, required: u64, optional: u64) -> [u8; OFFER_LEN] {
    let mut bytes = [0; OFFER_LEN];
    bytes[..2].copy_from_slice(&minimum.to_be_bytes());
    bytes[2..4].copy_from_slice(&maximum.to_be_bytes());
    bytes[4..12].copy_from_slice(&required.to_be_bytes());
    bytes[12..].copy_from_slice(&optional.to_be_bytes());
    bytes
}

pub fn read_offer(bytes: &[u8; OFFER_LEN]) -> Offer {
    Offer {
        minimum: u16::from_be_bytes(bytes[..2].try_into().unwrap()),
        maximum: u16::from_be_bytes(bytes[2..4].try_into().unwrap()),
        required: u64::from_be_bytes(bytes[4..12].try_into().unwrap()),
        optional: u64::from_be_bytes(bytes[12..].try_into().unwrap()),
    }
}

pub fn read_selection(bytes: &[u8; SELECTION_LEN]) -> Selection {
    Selection {
        version: u16::from_be_bytes(bytes[..2].try_into().unwrap()),
        features: u64::from_be_bytes(bytes[2..].try_into().unwrap()),
    }
}

pub const ENGINE_VERSION: Version = Version::new(0, 1, 0);
pub const STORAGE_GENERATION: u32 = 1;
pub const STAMP_LEN: usize = 48;
pub const STAMP_MAGIC: &[u8; 8] = b"SSDBRL\x01\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageStep {
    pub from: u32,
    pub to: u32,
    pub reversible: bool,
}

/// No on-disk generation change is registered. Schema rollback remains the
/// existing table migration, not a second copy of those rows.
pub const STORAGE_STEPS: &[StorageStep] = &[];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageMove {
    Unchanged,
    Upgrade { from: u32, to: u32 },
    Rollback { from: u32, to: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoragePlanError {
    Invalid,
    NewerThanEngine,
    NoStep,
    Irreversible,
}

pub fn plan_storage(stored: u32, target: u32) -> Result<StorageMove, StoragePlanError> {
    if stored == 0 || target == 0 || target > STORAGE_GENERATION {
        return Err(StoragePlanError::Invalid);
    }
    if stored > STORAGE_GENERATION {
        return Err(StoragePlanError::NewerThanEngine);
    }
    if stored == target {
        return Ok(StorageMove::Unchanged);
    }
    if stored < target {
        return follow_steps(stored, target, false);
    }
    follow_steps(stored, target, true)
}

fn follow_steps(stored: u32, target: u32, reverse: bool) -> Result<StorageMove, StoragePlanError> {
    let mut cursor = stored;
    for _ in 0..=STORAGE_STEPS.len() {
        if cursor == target {
            return if reverse {
                Ok(StorageMove::Rollback {
                    from: stored,
                    to: target,
                })
            } else {
                Ok(StorageMove::Upgrade {
                    from: stored,
                    to: target,
                })
            };
        }
        let step = STORAGE_STEPS.iter().find(|step| {
            if reverse {
                step.reversible && step.to == cursor && step.from < cursor && step.from >= target
            } else {
                step.from == cursor && step.to > cursor && step.to <= target
            }
        });
        let Some(step) = step else {
            return Err(if reverse {
                StoragePlanError::Irreversible
            } else {
                StoragePlanError::NoStep
            });
        };
        cursor = if reverse { step.from } else { step.to };
    }
    Err(if reverse {
        StoragePlanError::Irreversible
    } else {
        StoragePlanError::NoStep
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseStamp {
    pub generation: u32,
    pub engine: Version,
    pub library: Version,
    pub previous_generation: u32,
    pub previous_engine: Version,
    pub previous_library: Version,
    pub upgrade_open: bool,
}

pub fn current_stamp() -> ReleaseStamp {
    ReleaseStamp {
        generation: STORAGE_GENERATION,
        engine: ENGINE_VERSION,
        library: LIBRARY_VERSION,
        previous_generation: 0,
        previous_engine: Version::new(0, 0, 0),
        previous_library: Version::new(0, 0, 0),
        upgrade_open: false,
    }
}

pub fn encode_stamp(stamp: &ReleaseStamp) -> Result<[u8; STAMP_LEN], StoragePlanError> {
    if stamp.generation == 0 || (stamp.upgrade_open && stamp.previous_generation == 0) {
        return Err(StoragePlanError::Invalid);
    }
    if stamp.previous_generation == 0
        && (stamp.previous_engine != Version::new(0, 0, 0)
            || stamp.previous_library != Version::new(0, 0, 0))
    {
        return Err(StoragePlanError::Invalid);
    }
    let mut bytes = [0; STAMP_LEN];
    bytes[..8].copy_from_slice(STAMP_MAGIC);
    bytes[8..12].copy_from_slice(&stamp.generation.to_be_bytes());
    write_version(&mut bytes[12..18], stamp.engine);
    write_version(&mut bytes[18..24], stamp.library);
    bytes[24..28].copy_from_slice(&stamp.previous_generation.to_be_bytes());
    write_version(&mut bytes[28..34], stamp.previous_engine);
    write_version(&mut bytes[34..40], stamp.previous_library);
    bytes[40..42].copy_from_slice(&(u16::from(stamp.upgrade_open)).to_be_bytes());
    Ok(bytes)
}

pub fn decode_stamp(bytes: &[u8]) -> Result<ReleaseStamp, StoragePlanError> {
    let bytes: &[u8; STAMP_LEN] = bytes.try_into().map_err(|_| StoragePlanError::Invalid)?;
    if &bytes[..8] != STAMP_MAGIC || bytes[42..] != [0; 6] {
        return Err(StoragePlanError::Invalid);
    }
    let flags = u16::from_be_bytes(bytes[40..42].try_into().unwrap());
    if flags > 1 {
        return Err(StoragePlanError::Invalid);
    }
    let stamp = ReleaseStamp {
        generation: u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
        engine: read_version(&bytes[12..18]),
        library: read_version(&bytes[18..24]),
        previous_generation: u32::from_be_bytes(bytes[24..28].try_into().unwrap()),
        previous_engine: read_version(&bytes[28..34]),
        previous_library: read_version(&bytes[34..40]),
        upgrade_open: flags == 1,
    };
    encode_stamp(&stamp)?;
    Ok(stamp)
}

pub fn begin_upgrade(stamp: &ReleaseStamp, target: u32) -> Result<ReleaseStamp, StoragePlanError> {
    match plan_storage(stamp.generation, target)? {
        StorageMove::Upgrade { .. } => Ok(ReleaseStamp {
            generation: target,
            engine: ENGINE_VERSION,
            library: LIBRARY_VERSION,
            previous_generation: stamp.generation,
            previous_engine: stamp.engine,
            previous_library: stamp.library,
            upgrade_open: true,
        }),
        StorageMove::Unchanged => Err(StoragePlanError::NoStep),
        StorageMove::Rollback { .. } => Err(StoragePlanError::Invalid),
    }
}

pub fn rollback_stamp(stamp: &ReleaseStamp) -> Result<ReleaseStamp, StoragePlanError> {
    if stamp.previous_generation == 0 {
        return Err(StoragePlanError::Irreversible);
    }
    if !stamp.upgrade_open {
        match plan_storage(stamp.generation, stamp.previous_generation) {
            Ok(StorageMove::Rollback { .. }) => {}
            Err(StoragePlanError::NewerThanEngine) | Ok(_) => {
                return Err(StoragePlanError::Irreversible);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(ReleaseStamp {
        generation: stamp.previous_generation,
        engine: stamp.previous_engine,
        library: stamp.previous_library,
        previous_generation: 0,
        previous_engine: Version::new(0, 0, 0),
        previous_library: Version::new(0, 0, 0),
        upgrade_open: false,
    })
}

fn write_version(out: &mut [u8], version: Version) {
    out[..2].copy_from_slice(&version.major.to_be_bytes());
    out[2..4].copy_from_slice(&version.minor.to_be_bytes());
    out[4..6].copy_from_slice(&version.patch.to_be_bytes());
}

fn read_version(bytes: &[u8]) -> Version {
    Version::new(
        u16::from_be_bytes(bytes[..2].try_into().unwrap()),
        u16::from_be_bytes(bytes[2..4].try_into().unwrap()),
        u16::from_be_bytes(bytes[4..6].try_into().unwrap()),
    )
}

#[cfg(feature = "client")]
pub mod client;
