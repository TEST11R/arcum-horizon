//! Release admission. Passing this gate does not install, sign, or activate
//! a package. Rollback still needs a distinct previous digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackagePin {
    pub digest: [u8; 32],
    pub previous: [u8; 32],
    pub signature_present: bool,
    pub rollback: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    Unsigned,
    Empty,
    SameAsFailed,
    MissingPrevious,
}

pub fn admit(pin: PackagePin, failed: &[u8; 32]) -> Result<(), ReleaseError> {
    if pin.digest == [0; 32] {
        return Err(ReleaseError::Empty);
    }
    if !pin.signature_present {
        return Err(ReleaseError::Unsigned);
    }
    if pin.digest == *failed {
        return Err(ReleaseError::SameAsFailed);
    }
    if pin.rollback && (pin.previous == [0; 32] || pin.previous == pin.digest) {
        return Err(ReleaseError::MissingPrevious);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_failed_and_empty_rollback_are_refused() {
        let digest = [2u8; 32];
        let previous = [1u8; 32];
        let failed = [9u8; 32];
        assert!(admit(
            PackagePin {
                digest,
                previous,
                signature_present: true,
                rollback: true,
            },
            &failed,
        )
        .is_ok());
        assert_eq!(
            admit(
                PackagePin {
                    digest,
                    previous,
                    signature_present: false,
                    rollback: false,
                },
                &failed,
            ),
            Err(ReleaseError::Unsigned)
        );
        assert_eq!(
            admit(
                PackagePin {
                    digest: failed,
                    previous,
                    signature_present: true,
                    rollback: false,
                },
                &failed,
            ),
            Err(ReleaseError::SameAsFailed)
        );
        assert_eq!(
            admit(
                PackagePin {
                    digest,
                    previous: [0; 32],
                    signature_present: true,
                    rollback: true,
                },
                &failed,
            ),
            Err(ReleaseError::MissingPrevious)
        );
        assert_eq!(
            admit(
                PackagePin {
                    digest: [0; 32],
                    previous,
                    signature_present: true,
                    rollback: false,
                },
                &failed,
            ),
            Err(ReleaseError::Empty)
        );
    }
}
