#![forbid(unsafe_code)]

//! Versioned Mini Horizon contracts.
//!
//! These types name deployment, identity and effect boundaries. They do not
//! reimplement AMF invocation scopes, ANP transport, ZERO or SSDB.

pub const CHECKPOINT: &str = "CP-012";
pub const CONTRACT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeploymentMode {
    Embedded,
    Sidecar,
    Federated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityKind {
    Human,
    Service,
    Workload,
    Agent,
}

/// Effect class is descriptive. It never grants authority by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectClass {
    Pure,
    Read,
    Write,
    External,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceLevel {
    /// Source was inspected. Behavior was not re-executed here.
    Inspected,
    /// Code exists in this repository.
    Implemented,
    /// Exercised by a test in this repository. Scope is stated separately.
    Tested,
    /// Not reached. Do not treat documentation as this level.
    NotQualified,
    /// Not reached.
    NotProductionApproved,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedName(String);

impl BoundedName {
    pub fn parse(value: impl Into<String>) -> Result<Self, ContractError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b':'
            })
        {
            return Err(ContractError::InvalidName);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractError {
    InvalidName,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_bounded() {
        assert!(BoundedName::parse("").is_err());
        assert!(BoundedName::parse("tenant-a").is_ok());
        assert!(BoundedName::parse("a".repeat(129)).is_err());
        assert!(BoundedName::parse("bad name").is_err());
    }
}
