//! Offline policy for exact signed release candidates; no activation.
use crate::release::VerifiedRelease;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionError {
    Signer,
    Sequence,
    RollbackPin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Upgrade,
    Rollback,
}

/// An independent operator record. An older valid signature is not consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackPin {
    pub current_manifest: [u8; 32],
    pub target_manifest: [u8; 32],
    pub minimum_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transition {
    pub direction: Direction,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_manifest: [u8; 32],
    pub to_manifest: [u8; 32],
}

#[derive(Debug)]
pub enum PreflightError {
    Current(crate::deployment::OpenError),
    CurrentPin,
    Candidate(crate::release_staging::Error),
    Policy(TransitionError),
}

#[derive(Clone, Copy)]
pub struct BasePin<'a> {
    pub signer: &'a [u8; 32],
    pub sequence: u64,
    pub manifest: [u8; 32],
}

/// Verify the installed source and an inert candidate independently before
/// comparing them. This does not change the selected release or scope.
pub fn preflight_transition(
    current: crate::deployment::ReleasePaths<'_>,
    current_pin: BasePin<'_>,
    candidate_directory: &std::path::Path,
    candidate_pin: BasePin<'_>,
    rollback: Option<RollbackPin>,
) -> Result<Transition, PreflightError> {
    let source = current
        .preflight(current_pin.signer, current_pin.sequence)
        .map_err(PreflightError::Current)?;
    if source.manifest_digest() != current_pin.manifest {
        return Err(PreflightError::CurrentPin);
    }
    let candidate = crate::release_staging::verify_staged_base(
        candidate_directory,
        candidate_pin.signer,
        candidate_pin.sequence,
        candidate_pin.manifest,
    )
    .map_err(PreflightError::Candidate)?;
    compare(&source, &candidate, rollback).map_err(PreflightError::Policy)
}

/// Compare only independently verified package manifests. This is not
/// a durable sequence fence, upgrade command, or compatibility proof.
pub fn compare(
    current: &VerifiedRelease,
    candidate: &VerifiedRelease,
    rollback: Option<RollbackPin>,
) -> Result<Transition, TransitionError> {
    if current.authority() != candidate.authority() {
        return Err(TransitionError::Signer);
    }
    let from_sequence = current.sequence();
    let to_sequence = candidate.sequence();
    let from_manifest = current.manifest_digest();
    let to_manifest = candidate.manifest_digest();
    let direction = match (to_sequence.cmp(&from_sequence), rollback) {
        (std::cmp::Ordering::Greater, None) => Direction::Upgrade,
        (std::cmp::Ordering::Less, Some(pin)) => {
            if pin.minimum_sequence == 0
                || to_sequence < pin.minimum_sequence
                || pin.current_manifest != from_manifest
                || pin.target_manifest != to_manifest
            {
                return Err(TransitionError::RollbackPin);
            }
            Direction::Rollback
        }
        _ => return Err(TransitionError::Sequence),
    };
    Ok(Transition {
        direction,
        from_sequence,
        to_sequence,
        from_manifest,
        to_manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::unsigned_manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn signed(seq: u64, seed: u8, version: u8) -> VerifiedRelease {
        let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let bytes = unsigned_manifest(seq, [version; 32], [9; 32]).unwrap();
        VerifiedRelease::verify(
            &bytes,
            key.sign(&bytes).as_ref(),
            key.public_key().as_ref().try_into().unwrap(),
            seq,
        )
        .unwrap()
    }

    #[test]
    fn only_forward_or_exact_independent_rollback_is_eligible() {
        let old = signed(4, 1, 4);
        let new = signed(5, 1, 5);
        let fork = signed(4, 1, 6);
        let foreign = signed(6, 2, 6);
        assert_eq!(
            compare(&old, &new, None).unwrap().direction,
            Direction::Upgrade
        );
        assert_eq!(compare(&old, &fork, None), Err(TransitionError::Sequence));
        assert_eq!(compare(&new, &old, None), Err(TransitionError::Sequence));
        assert_eq!(compare(&new, &foreign, None), Err(TransitionError::Signer));
        let pin = RollbackPin {
            current_manifest: new.manifest_digest(),
            target_manifest: old.manifest_digest(),
            minimum_sequence: 4,
        };
        assert_eq!(
            compare(&new, &old, Some(pin)).unwrap().direction,
            Direction::Rollback
        );
        assert_eq!(
            compare(&new, &fork, Some(pin)),
            Err(TransitionError::RollbackPin)
        );
        assert_eq!(
            compare(
                &new,
                &old,
                Some(RollbackPin {
                    minimum_sequence: 5,
                    ..pin
                })
            ),
            Err(TransitionError::RollbackPin)
        );
    }
}
