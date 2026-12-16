//! Signed, operator-pinned before-image commitment for read-only recovery.
//! No database write, durable switch, or reopened service is inferred.
use crate::{components::open_controlled, deployment::record, release::VerifiedRelease};
use horizon_core::catalogue::Name;
use horizon_store::{
    migration_audit::{BackfillPreview, MigrationComparison, AUDIT_REQUESTS},
    migration_evidence::{AuditCommitment, AUDIT_COMMITMENT_LEN},
};
use ring::signature::{UnparsedPublicKey, ED25519};
use std::{
    cell::{Cell, RefCell},
    io,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DOMAIN: &[u8; 8] = b"HZMIGS01";
const MAX_WINDOW: u64 = 86_400;
const SOURCE_OFFSET: usize = 72;
pub const MANIFEST_LEN: usize = SOURCE_OFFSET + AUDIT_COMMITMENT_LEN;

#[derive(Debug)]
pub enum Error {
    InvalidRecord,
    EmptyBaselineRequiresSchemaEvidence,
    Signature,
    Scope,
    Expired,
    Clock,
    Io(io::Error),
    Candidate(horizon_store::Error),
}

pub struct OperatorPolicy<'a> {
    pub key: &'a [u8; 32],
    pub attempt: [u8; 16],
    pub release: &'a VerifiedRelease,
}

pub struct VerifiedMigrationBaseline {
    audit: AuditCommitment,
    issued_at: u64,
    expires_at: u64,
}

/// Exact record for an independently pinned maintenance key to sign.
/// Never includes raw catalogue rows or grants permission to write.
pub fn signing_record(
    audit: &AuditCommitment,
    release: &VerifiedRelease,
    attempt: [u8; 16],
    issued_at: u64,
    expires_at: u64,
) -> Result<[u8; MANIFEST_LEN], Error> {
    if attempt == [0; 16] || !valid_window(issued_at, expires_at) {
        return Err(Error::InvalidRecord);
    }
    require_row_evidence(audit)?;
    let mut record = [0; MANIFEST_LEN];
    record[..8].copy_from_slice(DOMAIN);
    record[8..24].copy_from_slice(&attempt);
    record[24..32].copy_from_slice(&issued_at.to_be_bytes());
    record[32..40].copy_from_slice(&expires_at.to_be_bytes());
    record[40..72].copy_from_slice(&release.manifest_digest());
    record[SOURCE_OFFSET..].copy_from_slice(&audit.encode());
    Ok(record)
}

impl VerifiedMigrationBaseline {
    /// Read bounded operator files under the existing protected path rule.
    pub fn open(
        manifest_path: &Path,
        signature_path: &Path,
        policy: OperatorPolicy<'_>,
    ) -> Result<Self, Error> {
        let manifest = record::<MANIFEST_LEN>(open_controlled(manifest_path).map_err(Error::Io)?)
            .map_err(Error::Io)?;
        let signature =
            record::<64>(open_controlled(signature_path).map_err(Error::Io)?).map_err(Error::Io)?;
        Self::verify_at(&manifest, &signature, policy, now()?)
    }

    fn verify_at(
        manifest: &[u8],
        signature: &[u8],
        policy: OperatorPolicy<'_>,
        observed: u64,
    ) -> Result<Self, Error> {
        let manifest: &[u8; MANIFEST_LEN] =
            manifest.try_into().map_err(|_| Error::InvalidRecord)?;
        if &manifest[..8] != DOMAIN || policy.attempt == [0; 16] {
            return Err(Error::InvalidRecord);
        }
        if policy.key == &policy.release.authority() {
            return Err(Error::Scope);
        }
        UnparsedPublicKey::new(&ED25519, policy.key)
            .verify(manifest, signature)
            .map_err(|_| Error::Signature)?;
        if manifest[8..24] != policy.attempt || manifest[40..72] != policy.release.manifest_digest()
        {
            return Err(Error::Scope);
        }
        let issued_at = u64::from_be_bytes(manifest[24..32].try_into().unwrap());
        let expires_at = u64::from_be_bytes(manifest[32..40].try_into().unwrap());
        if !valid_window(issued_at, expires_at) {
            return Err(Error::InvalidRecord);
        }
        let audit = AuditCommitment::decode(&manifest[SOURCE_OFFSET..])
            .map_err(|_| Error::InvalidRecord)?;
        require_row_evidence(&audit)?;
        let result = Self {
            audit,
            issued_at,
            expires_at,
        };
        result.check_time(observed)?;
        Ok(result)
    }

    /// Count remaining markers after restart under the signed maintenance
    /// window. This diagnostic cannot resume a write or replace reconcile.
    pub fn preview(
        &self,
        tenant: &Name,
        endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<BackfillPreview, Error> {
        let start = Instant::now();
        self.within_window(
            wall_time,
            || start.elapsed(),
            |allowed| {
                self.audit
                    .preview_candidate_while(tenant, endpoint, ids, allowed)
                    .map_err(Error::Candidate)
            },
        )
    }

    /// Validate one currently reachable private candidate against the signed
    /// source. Caller manages service lifecycle independently. Read-only and
    /// without sharing the proof's raw app data or elevating the descriptor.
    pub fn reconcile(
        &self,
        tenant: &Name,
        endpoint: impl AsRef<Path>,
        ids: &[[u8; 16]; AUDIT_REQUESTS],
    ) -> Result<MigrationComparison, Error> {
        let start = Instant::now();
        self.within_window(
            wall_time,
            || start.elapsed(),
            |allowed| {
                self.audit
                    .verify_candidate_while(tenant, endpoint, ids, allowed)
                    .map_err(Error::Candidate)
            },
        )
    }

    fn within_window<T>(
        &self,
        clock: impl Fn() -> Result<Duration, Error>,
        elapsed: impl Fn() -> Duration,
        read: impl FnOnce(&dyn Fn() -> bool) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let before = clock()?;
        self.check_time(before.as_secs())?;
        let remaining = Duration::from_secs(self.expires_at) - before;
        let last = Cell::new(before);
        let failure = RefCell::new(None);
        let check = || {
            let after = clock()?;
            if after < last.get() {
                return Err(Error::Clock);
            }
            last.set(after);
            self.check_time(after.as_secs())?;
            if elapsed() >= remaining {
                return Err(Error::Expired);
            }
            Ok(())
        };
        let allowed = || {
            if failure.borrow().is_some() {
                return false;
            }
            if let Err(error) = check() {
                failure.replace(Some(error));
                return false;
            }
            true
        };
        let result = read(&allowed);
        if !allowed() {
            return Err(failure.into_inner().expect("failed guard records reason"));
        }
        result
    }

    fn check_time(&self, time: u64) -> Result<(), Error> {
        if !(self.issued_at..self.expires_at).contains(&time) {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

// Native descriptors provide a column count and revision, not column
// types. An empty match cannot supply any decoded value evidence at all.
fn require_row_evidence(audit: &AuditCommitment) -> Result<(), Error> {
    if audit.row_count() == 0 {
        return Err(Error::EmptyBaselineRequiresSchemaEvidence);
    }
    Ok(())
}

fn valid_window(issued: u64, expires: u64) -> bool {
    issued != 0
        && expires
            .checked_sub(issued)
            .is_some_and(|window| (1..=MAX_WINDOW).contains(&window))
}

fn now() -> Result<u64, Error> {
    wall_time().map(|value| value.as_secs())
}

fn wall_time() -> Result<Duration, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::fixture_release;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::cell::Cell;

    fn baseline() -> AuditCommitment {
        let mut wire = [0; AUDIT_COMMITMENT_LEN];
        wire[..8].copy_from_slice(b"HZMIGC01");
        wire[8..40].fill(17);
        wire[40..72].fill(19);
        wire[72..80].copy_from_slice(&23u64.to_be_bytes());
        wire[80..88].copy_from_slice(&27u64.to_be_bytes());
        wire[88..90].copy_from_slice(&2u16.to_be_bytes());
        AuditCommitment::decode(&wire).unwrap()
    }

    fn release(sequence: u64) -> VerifiedRelease {
        let (manifest, signature, key) = fixture_release(sequence, [1; 32], [2; 32]);
        VerifiedRelease::verify(&manifest, &signature, &key, sequence).unwrap()
    }

    #[test]
    fn signed_baseline_pins_attempt_release_and_independent_maintenance_key() {
        let current = release(23);
        let wrong_release = release(24);
        let attempt = [13; 16];
        let signer = Ed25519KeyPair::from_seed_unchecked(&[47; 32]).unwrap();
        let key: [u8; 32] = signer.public_key().as_ref().try_into().unwrap();
        let policy = || OperatorPolicy {
            key: &key,
            attempt,
            release: &current,
        };
        let signed = signing_record(&baseline(), &current, attempt, 100, 200).unwrap();
        let signature = signer.sign(&signed);
        let sig = signature.as_ref();
        assert!(VerifiedMigrationBaseline::verify_at(&signed, sig, policy(), 100).is_ok());
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(&signed, sig, policy(), 200),
            Err(Error::Expired)
        ));
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(&signed, sig, policy(), 99),
            Err(Error::Expired)
        ));
        for invalid in [
            OperatorPolicy {
                release: &wrong_release,
                ..policy()
            },
            OperatorPolicy {
                attempt: [14; 16],
                ..policy()
            },
            OperatorPolicy {
                key: &current.authority(),
                ..policy()
            },
        ] {
            assert!(matches!(
                VerifiedMigrationBaseline::verify_at(&signed, sig, invalid, 100),
                Err(Error::Scope)
            ));
        }
        let wrong_key = [48; 32];
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(
                &signed,
                sig,
                OperatorPolicy {
                    key: &wrong_key,
                    ..policy()
                },
                100
            ),
            Err(Error::Signature)
        ));
        let mut edited = signed;
        edited[SOURCE_OFFSET + 12] ^= 1;
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(&edited, sig, policy(), 100),
            Err(Error::Signature)
        ));
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(
                &[signed.as_slice(), &[0]].concat(),
                sig,
                policy(),
                100
            ),
            Err(Error::InvalidRecord)
        ));
        assert!(signing_record(&baseline(), &current, attempt, 100, 100 + MAX_WINDOW + 1).is_err());
    }

    #[test]
    fn signed_preview_refuses_expired_attempt_before_descriptor_access() {
        let current = release(23);
        let attempt = [13; 16];
        let signer = Ed25519KeyPair::from_seed_unchecked(&[47; 32]).unwrap();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let signed = signing_record(&baseline(), &current, attempt, 100, 200).unwrap();
        let proof = VerifiedMigrationBaseline::verify_at(
            &signed,
            signer.sign(&signed).as_ref(),
            OperatorPolicy {
                key: &key,
                attempt,
                release: &current,
            },
            100,
        )
        .unwrap();
        assert!(matches!(
            proof.preview(
                &Name::parse("a").unwrap(),
                "/dev/null/closed",
                &[[0; 16]; AUDIT_REQUESTS]
            ),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn candidate_result_is_not_disclosed_when_maintenance_window_expired() {
        let proof = VerifiedMigrationBaseline {
            audit: baseline(),
            issued_at: 100,
            expires_at: 200,
        };
        let time = Cell::new(199);
        let clock = || Ok(Duration::from_secs(time.get()));
        let result = proof.within_window(
            clock,
            || Duration::ZERO,
            |_| {
                time.set(200);
                Ok("not disclosed")
            },
        );
        assert!(matches!(result, Err(Error::Expired)));
        assert!(matches!(
            proof.within_window(
                clock,
                || Duration::ZERO,
                |_| -> Result<(), Error> { panic!("must not open candidate after expiry") }
            ),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn rejects_wall_rewind_and_elapsed_window_even_with_in_range_wall_samples() {
        let proof = VerifiedMigrationBaseline {
            audit: baseline(),
            issued_at: 100,
            expires_at: 200,
        };
        let time = Cell::new(Duration::from_millis(190_750));
        let run = |after, elapsed_ms| {
            time.set(Duration::from_millis(190_750));
            proof.within_window(
                || Ok(time.get()),
                || Duration::from_millis(elapsed_ms),
                |_| {
                    time.set(Duration::from_millis(after));
                    Ok(1)
                },
            )
        };
        assert!(matches!(run(190_749, 1), Err(Error::Clock)));
        assert!(matches!(run(190_750, 9250), Err(Error::Expired)));
        assert!(matches!(run(195_000, 11_000), Err(Error::Expired)));
        assert_eq!(run(195_000, 9249).unwrap(), 1);
    }

    #[test]
    fn read_guard_refusal_is_sticky_even_if_wall_clock_recovers() {
        let proof = VerifiedMigrationBaseline {
            audit: baseline(),
            issued_at: 100,
            expires_at: 200,
        };
        let clock = Cell::new(180);
        let result = proof.within_window(
            || Ok(Duration::from_secs(clock.get())),
            || Duration::ZERO,
            |allowed| {
                assert!(allowed());
                clock.set(185);
                assert!(allowed());
                clock.set(184);
                assert!(!allowed());
                clock.set(190);
                assert!(!allowed());
                Ok("partial result")
            },
        );
        assert!(matches!(result, Err(Error::Clock)));
    }

    #[test]
    fn a_valid_signature_cannot_admit_an_empty_logical_baseline() {
        let current = release(23);
        let attempt = [25; 16];
        let signer = Ed25519KeyPair::from_seed_unchecked(&[47; 32]).unwrap();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let policy = || OperatorPolicy {
            key: &key,
            attempt,
            release: &current,
        };
        let mut logical = baseline().encode();
        logical[AUDIT_COMMITMENT_LEN - 2..].fill(0);
        let empty = AuditCommitment::decode(&logical).unwrap();
        assert!(matches!(
            signing_record(&empty, &current, attempt, 100, 200),
            Err(Error::EmptyBaselineRequiresSchemaEvidence)
        ));
        let mut record = signing_record(&baseline(), &current, attempt, 100, 200).unwrap();
        record[SOURCE_OFFSET..].copy_from_slice(&logical);
        let good_signature = signer.sign(&record);
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(&record, good_signature.as_ref(), policy(), 150),
            Err(Error::EmptyBaselineRequiresSchemaEvidence)
        ));
        assert!(matches!(
            VerifiedMigrationBaseline::verify_at(&record, &[0; 64], policy(), 150),
            Err(Error::Signature)
        ));
    }
}
