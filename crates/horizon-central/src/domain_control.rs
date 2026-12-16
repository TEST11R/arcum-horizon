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

/// Currently acceptable domain evidence from the configured independent
/// observer. This type is not a product access or publish grant.
pub struct VerifiedDomainControl {
    challenge: DomainChallenge,
    observed_ms: u64,
}

impl VerifiedDomainControl {
    pub fn verify(
        expected: DomainChallenge,
        pinned_observer_key: &[u8; 32],
        record: &[u8],
        signature: &[u8],
        now_ms: u64,
    ) -> Result<Self, Error> {
        let record: &[u8; RECORD_LEN] = record.try_into().map_err(|_| Error::InvalidRecord)?;
        if &record[..8] != DOMAIN {
            return Err(Error::InvalidRecord);
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pinned_observer_key)
            .verify(record, signature)
            .map_err(|_| Error::Signature)?;
        let observed_ms = u64::from_be_bytes(record[88..96].try_into().unwrap());
        if expected.signing_record(observed_ms)? != *record {
            return Err(Error::WrongClaim);
        }
        let verified = Self {
            challenge: expected,
            observed_ms,
        };
        verified.check_current(now_ms)?;
        Ok(verified)
    }

    /// Read the exact verified scope while it is still current. The
    /// resulting evidence remains separate from management authorization.
    pub fn binding(&self, now_ms: u64) -> Result<horizon_core::gateway::DomainBinding, Error> {
        self.check_current(now_ms)?;
        Ok(horizon_core::gateway::DomainBinding {
            host: self.challenge.host.clone(),
            owner: self.challenge.owner.clone(),
            revision: self.challenge.revision,
            verified_until_ms: self.challenge.expires_ms,
        })
    }

    /// Readiness cannot precede the signed observation or survive expiry.
    pub fn check_current(&self, now_ms: u64) -> Result<(), Error> {
        if !(self.observed_ms..self.challenge.expires_ms).contains(&now_ms) {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// Local construction from already authenticated DNS evidence. Route grants,
/// signed health, transport identity and application authorization remain
/// separate requirements. Never expose this as an HTTP transition.
pub fn admitted_snapshot(
    domains: &[VerifiedDomainControl],
    routes: &[horizon_core::gateway::RouteSpec],
    now_ms: u64,
) -> Result<horizon_core::gateway::GatewaySnapshot, Error> {
    // Match the core snapshot ceiling before allocating anything.
    if domains.len() > horizon_core::gateway::MAX_DOMAINS {
        return Err(Error::InvalidSnapshot);
    }
    let domains = domains
        .iter()
        .map(|proof| proof.binding(now_ms))
        .collect::<Result<Vec<_>, _>>()?;
    horizon_core::gateway::GatewaySnapshot::new(&domains, routes)
        .map_err(|_| Error::InvalidSnapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{
        catalogue::{AppKey, Protocol, ServiceKey, ZoneKey},
        gateway::{PublicMethod, PublicPath, RequestKey, RouteSpec, RouteState},
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    fn challenge(host: &str, tenant: &str, revision: u64, nonce: [u8; 32]) -> DomainChallenge {
        DomainChallenge::new(
            PublicHost::parse(host).unwrap(),
            name(tenant),
            revision,
            nonce,
            100,
            200,
        )
        .unwrap()
    }

    #[test]
    fn signed_record_binds_exact_authority_owner_revision_nonce_and_freshness() {
        let expected = || challenge("shop.example.test", "a", 2, [31; 32]);
        let key = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
        let other = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = key.public_key().as_ref().try_into().unwrap();
        let record = expected().signing_record(120).unwrap();
        let signature = key.sign(&record);
        let sig = signature.as_ref();
        assert!(VerifiedDomainControl::verify(expected(), &public, &record, sig, 120).is_ok());
        for wrong in [
            challenge("other.example.test", "a", 2, [31; 32]),
            challenge("shop.example.test", "b", 2, [31; 32]),
            challenge("shop.example.test", "a", 3, [31; 32]),
            challenge("shop.example.test", "a", 2, [32; 32]),
        ] {
            assert_eq!(
                VerifiedDomainControl::verify(wrong, &public, &record, sig, 120).err(),
                Some(Error::WrongClaim)
            );
        }
        for now in [119, 200] {
            assert_eq!(
                VerifiedDomainControl::verify(expected(), &public, &record, sig, now).err(),
                Some(Error::Expired)
            );
        }
        assert_eq!(
            VerifiedDomainControl::verify(
                expected(),
                other.public_key().as_ref().try_into().unwrap(),
                &record,
                sig,
                120
            )
            .err(),
            Some(Error::Signature)
        );
        let mut wrong = record;
        wrong[75] ^= 1;
        assert_eq!(
            VerifiedDomainControl::verify(expected(), &public, &wrong, sig, 120).err(),
            Some(Error::Signature)
        );
        assert_eq!(
            VerifiedDomainControl::verify(
                expected(),
                &public,
                &[record.as_slice(), &[0]].concat(),
                sig,
                120
            )
            .err(),
            Some(Error::InvalidRecord)
        );
    }

    fn route() -> RouteSpec {
        let owner = name("a");
        RouteSpec {
            request: RequestKey {
                host: PublicHost::parse("shop.example.test").unwrap(),
                path: PublicPath::parse("/items").unwrap(),
                method: PublicMethod::Get,
            },
            owner: owner.clone(),
            revision: 1,
            state: RouteState::Published,
            expires_at_ms: 400,
            ingress: name("edge"),
            service_revision: 4,
            protocol: Protocol::Http,
            primary: ServiceKey {
                app: AppKey {
                    zone: ZoneKey {
                        tenant: owner,
                        zone: name("eu"),
                    },
                    app: name("shop"),
                    deployment: name("one"),
                },
                service: name("items"),
            },
            read_replicas: vec![],
            max_body_bytes: 8,
        }
    }
    #[test]
    fn a_fresh_domain_proof_does_not_admit_foreign_or_duplicate_routes() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
        let public = key.public_key().as_ref().try_into().unwrap();
        let proof = || {
            let challenge = challenge("shop.example.test", "a", 2, [31; 32]);
            let record = challenge.signing_record(150).unwrap();
            VerifiedDomainControl::verify(
                challenge,
                &public,
                &record,
                key.sign(&record).as_ref(),
                150,
            )
            .unwrap()
        };
        let item = route();
        let snapshot = admitted_snapshot(&[proof()], std::slice::from_ref(&item), 150).unwrap();
        assert!(snapshot.inspect_exact(&item.request, 199).is_ok());
        assert!(snapshot.inspect_exact(&item.request, 200).is_err());
        assert!(admitted_snapshot(&[proof()], std::slice::from_ref(&item), 200).is_err());
        assert!(admitted_snapshot(&[proof(), proof()], std::slice::from_ref(&item), 150).is_err());
        let mut foreign = item.clone();
        foreign.owner = name("b");
        foreign.primary.app.zone.tenant = name("b");
        assert!(admitted_snapshot(&[proof()], &[foreign], 150).is_err());
        assert!(admitted_snapshot(&[], &[item], 150).is_err());
    }
}
