//! Exact, bounded claims for a separately pinned domain-control verifier.
//! No DNS query, domain mutation, listening socket, or route authorization.
use horizon_core::{catalogue::Name, gateway::PublicHost};
use ring::digest::{Context, SHA256};

const DOMAIN: &[u8; 8] = b"HZDNS001";
const SCOPE: &[u8; 8] = b"HZDNSCP1";
const MAX_CHALLENGE_MS: u64 = 300_000;
pub const RECORD_LEN: usize = 104;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidChallenge,
    InvalidRecord,
    Signature,
    WrongClaim,
    Expired,
    InvalidSnapshot,
}

/// Trusted operator's exact proposed challenge. A DNS adapter still has to
/// observe control independently before any signature is issued.
pub struct DomainChallenge {
    host: PublicHost,
    owner: Name,
    revision: u64,
    nonce: [u8; 32],
    issued_ms: u64,
    expires_ms: u64,
}

impl DomainChallenge {
    pub fn new(
        host: PublicHost,
        owner: Name,
        revision: u64,
        nonce: [u8; 32],
        issued_ms: u64,
        expires_ms: u64,
    ) -> Result<Self, Error> {
        if revision == 0
            || nonce == [0; 32]
            || issued_ms == 0
            || !expires_ms
                .checked_sub(issued_ms)
                .is_some_and(|ttl| (1..=MAX_CHALLENGE_MS).contains(&ttl))
        {
            return Err(Error::InvalidChallenge);
        }
        Ok(Self {
            host,
            owner,
            revision,
            nonce,
            issued_ms,
            expires_ms,
        })
    }

    pub fn signing_record(&self, observed_ms: u64) -> Result<[u8; RECORD_LEN], Error> {
        if !(self.issued_ms..self.expires_ms).contains(&observed_ms) {
            return Err(Error::Expired);
        }
        let mut wire = [0; RECORD_LEN];
        wire[..8].copy_from_slice(DOMAIN);
        wire[8..40].copy_from_slice(&self.scope_digest());
        wire[40..72].copy_from_slice(&self.nonce);
        wire[72..80].copy_from_slice(&self.revision.to_be_bytes());
        wire[80..88].copy_from_slice(&self.issued_ms.to_be_bytes());
        wire[88..96].copy_from_slice(&observed_ms.to_be_bytes());
        wire[96..104].copy_from_slice(&self.expires_ms.to_be_bytes());
        Ok(wire)
    }

    fn scope_digest(&self) -> [u8; 32] {
        let mut hash = Context::new(&SHA256);
        hash.update(SCOPE);
        for value in [self.host.as_str(), self.owner.as_str()] {
            hash.update(&[value.len() as u8]);
            hash.update(value.as_bytes());
        }
        hash.finish().as_ref().try_into().unwrap()
    }
}
