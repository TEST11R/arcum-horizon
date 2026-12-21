//! Live local Auth health + native SSDB zone placement + installed Mini Horizon V2
//! readback boundary.
//!
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! This verifies local lab readback boundaries only; it grants no release
//! authority, no execution capability, and no multi-host transport proof.

use horizon_auth::{Client, Denial};
use horizon_core::zonal_v2::HostPin;
use horizon_store::{
    zone::{InstalledV2Observation, Registry},
    Error as StoreError,
};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V2ReadbackError {
    AuthUnavailable,
    AuthDenied,
    PlacementMismatch,
    StorageUnavailable,
    InvalidPreflightOutput,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V2PreflightSummary {
    pub cpu_slots: u64,
    pub memory_bytes: u64,
    pub storage_bytes: u64,
}

fn map_auth_error(error: Denial) -> V2ReadbackError {
    match error {
        Denial::Unavailable => V2ReadbackError::AuthUnavailable,
        _ => V2ReadbackError::AuthDenied,
    }
}

fn map_store_error(error: StoreError) -> V2ReadbackError {
    match error {
        StoreError::Unavailable | StoreError::MutationUnknown => V2ReadbackError::StorageUnavailable,
        _ => V2ReadbackError::PlacementMismatch,
    }
}

/// Verify that the installed mini-horizon-host check-native-pinned output
/// matches the exact native-mode contract without starting any service.
pub fn parse_v2_preflight_output(stdout: &str) -> Result<V2PreflightSummary, V2ReadbackError> {
    let line = stdout.trim_end_matches('\n');
    if line.contains('\n') {
        return Err(V2ReadbackError::InvalidPreflightOutput);
    }
    let mut parts = line.split(' ');
    if parts.next() != Some("configuration-valid")
        || parts.next() != Some("mode=native")
    {
        return Err(V2ReadbackError::InvalidPreflightOutput);
    }
    let cpu_slots = parse_kv(parts.next(), "cpu_slots=")?;
    let memory_bytes = parse_kv(parts.next(), "memory_bytes=")?;
    let storage_bytes = parse_kv(parts.next(), "storage_bytes=")?;
    if parts.next() != Some("service_started=false") || parts.next().is_some() {
        return Err(V2ReadbackError::InvalidPreflightOutput);
    }
    if cpu_slots == 0 || memory_bytes == 0 || storage_bytes == 0 {
        return Err(V2ReadbackError::InvalidPreflightOutput);
    }
    Ok(V2PreflightSummary {
        cpu_slots,
        memory_bytes,
        storage_bytes,
    })
}

fn parse_kv(token: Option<&str>, prefix: &str) -> Result<u64, V2ReadbackError> {
    let raw = token
        .and_then(|value| value.strip_prefix(prefix))
        .ok_or(V2ReadbackError::InvalidPreflightOutput)?;
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return Err(V2ReadbackError::InvalidPreflightOutput);
    }
    raw.parse::<u64>()
        .map_err(|_| V2ReadbackError::InvalidPreflightOutput)
}

/// Confirm live Auth native health, live SSDB zone placement, and fresh
/// installed Mini Horizon V2 host observation in one fail-closed readback.
///
/// Auth native health is checked both before and after the SSDB + V2 readback
/// so any fallback (sealed-file) or mid-readback outage fails closed.
pub fn verify_live_v2_readback(
    auth: &Client,
    registry: &Registry,
    observe_ids: [[u8; 16]; 2],
    confirm_ids: [[u8; 16]; 2],
    pin: &HostPin<'_>,
    installation_generation: NonZeroU64,
    read_installed: impl FnMut() -> Result<Option<InstalledV2Observation>, StoreError>,
) -> Result<(), V2ReadbackError> {
    auth.verify_native_health().map_err(map_auth_error)?;
    registry
        .check_installed_v2_while(
            observe_ids,
            confirm_ids,
            pin,
            installation_generation,
            &|| true,
            read_installed,
        )
        .map_err(map_store_error)?;
    auth.verify_native_health().map_err(map_auth_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exact_native_v2_preflight_line() {
        let parsed = parse_v2_preflight_output(
            "configuration-valid mode=native cpu_slots=1 memory_bytes=1048576 storage_bytes=1048576 service_started=false\n",
        )
        .expect("exact native preflight line must parse");
        assert_eq!(
            parsed,
            V2PreflightSummary {
                cpu_slots: 1,
                memory_bytes: 1_048_576,
                storage_bytes: 1_048_576,
            }
        );
    }

    #[test]
    fn rejects_wrong_mode_started_service_or_extra_lines() {
        for bad in [
            "configuration-valid mode=legacy cpu_slots=1 memory_bytes=1048576 storage_bytes=1048576 service_started=false\n",
            "configuration-valid mode=native cpu_slots=1 memory_bytes=1048576 storage_bytes=1048576 service_started=true\n",
            "configuration-valid mode=native cpu_slots=0 memory_bytes=1048576 storage_bytes=1048576 service_started=false\n",
            "configuration-valid mode=native cpu_slots=1 memory_bytes=1048576 storage_bytes=1048576 service_started=false\nextra\n",
        ] {
            assert_eq!(
                parse_v2_preflight_output(bad),
                Err(V2ReadbackError::InvalidPreflightOutput)
            );
        }
    }
}
