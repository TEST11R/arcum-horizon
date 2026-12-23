//! Zone-link decisions for Mini Horizon peers.
//!
//! Registering a peer does not open a socket, mint a route, or authorize an
//! application. A partition fails closed. Reconnect does not replay a nonce
//! that was already accepted.
use crate::catalogue::Name;
use std::collections::{BTreeMap, BTreeSet};

const MAX_NONCES: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZonePeer {
    pub tenant: Name,
    pub zone: Name,
    pub mini_id: Name,
    pub generation: u64,
    pub identity: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkError {
    Identity,
    CrossTenant,
    StaleGeneration,
    UnknownPeer,
    Partitioned,
    Replay,
    Saturated,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum LinkState {
    Live(ZonePeer),
    Partitioned(ZonePeer),
}

#[derive(Clone, Debug, Default)]
pub struct LinkBook {
    links: BTreeMap<(String, String), LinkState>,
    nonces: BTreeSet<([u8; 32], u64)>,
}

impl LinkBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, expected_tenant: &Name, peer: ZonePeer) -> Result<(), LinkError> {
        validate_peer(expected_tenant, &peer)?;
        let key = key_of(&peer);
        if let Some(LinkState::Live(existing) | LinkState::Partitioned(existing)) =
            self.links.get(&key)
        {
            if existing.identity != peer.identity || existing.mini_id != peer.mini_id {
                return Err(LinkError::Identity);
            }
            if peer.generation < existing.generation {
                return Err(LinkError::StaleGeneration);
            }
        }
        self.links.insert(key, LinkState::Live(peer));
        Ok(())
    }

    pub fn partition(&mut self, tenant: &Name, zone: &Name) -> Result<(), LinkError> {
        let key = (tenant.as_str().to_owned(), zone.as_str().to_owned());
        match self.links.get(&key) {
            Some(LinkState::Live(peer) | LinkState::Partitioned(peer)) => {
                let peer = peer.clone();
                self.links.insert(key, LinkState::Partitioned(peer));
                Ok(())
            }
            None => Err(LinkError::UnknownPeer),
        }
    }

    pub fn reconnect(&mut self, expected_tenant: &Name, peer: ZonePeer) -> Result<(), LinkError> {
        validate_peer(expected_tenant, &peer)?;
        let key = key_of(&peer);
        let Some(state) = self.links.get(&key) else {
            return Err(LinkError::UnknownPeer);
        };
        let stored = match state {
            LinkState::Live(peer) | LinkState::Partitioned(peer) => peer,
        };
        if stored.identity != peer.identity || stored.mini_id != peer.mini_id {
            return Err(LinkError::Identity);
        }
        if peer.generation < stored.generation {
            return Err(LinkError::StaleGeneration);
        }
        self.links.insert(key, LinkState::Live(peer));
        Ok(())
    }

    /// Accept one message only while the link is live and the nonce is new.
    pub fn accept(
        &mut self,
        tenant: &Name,
        zone: &Name,
        identity: [u8; 32],
        generation: u64,
        nonce: u64,
    ) -> Result<(), LinkError> {
        if nonce == 0 || identity == [0; 32] {
            return Err(LinkError::Identity);
        }
        let key = (tenant.as_str().to_owned(), zone.as_str().to_owned());
        let Some(state) = self.links.get(&key) else {
            return Err(LinkError::UnknownPeer);
        };
        let peer = match state {
            LinkState::Partitioned(_) => return Err(LinkError::Partitioned),
            LinkState::Live(peer) => peer,
        };
        if peer.identity != identity || peer.generation != generation {
            return Err(LinkError::Identity);
        }
        let mark = (identity, nonce);
        if self.nonces.contains(&mark) {
            return Err(LinkError::Replay);
        }
        if self.nonces.len() >= MAX_NONCES {
            return Err(LinkError::Saturated);
        }
        self.nonces.insert(mark);
        Ok(())
    }
}

fn validate_peer(expected_tenant: &Name, peer: &ZonePeer) -> Result<(), LinkError> {
    if &peer.tenant != expected_tenant {
        return Err(LinkError::CrossTenant);
    }
    if peer.generation == 0 || peer.identity == [0; 32] {
        return Err(LinkError::Identity);
    }
    Ok(())
}

fn key_of(peer: &ZonePeer) -> (String, String) {
    (
        peer.tenant.as_str().to_owned(),
        peer.zone.as_str().to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    fn peer(generation: u64, identity_byte: u8) -> ZonePeer {
        ZonePeer {
            tenant: name("owner"),
            zone: name("lab"),
            mini_id: name("mini-era"),
            generation,
            identity: [identity_byte; 32],
        }
    }

    #[test]
    fn partition_blocks_until_the_same_identity_reconnects() {
        let mut book = LinkBook::new();
        let tenant = name("owner");
        book.register(&tenant, peer(1, 4)).unwrap();
        book.accept(&tenant, &name("lab"), [4; 32], 1, 9).unwrap();
        book.partition(&tenant, &name("lab")).unwrap();
        assert_eq!(
            book.accept(&tenant, &name("lab"), [4; 32], 1, 10),
            Err(LinkError::Partitioned)
        );
        assert_eq!(
            book.reconnect(&tenant, peer(1, 9)),
            Err(LinkError::Identity)
        );
        book.reconnect(&tenant, peer(2, 4)).unwrap();
        book.accept(&tenant, &name("lab"), [4; 32], 2, 10).unwrap();
        assert_eq!(
            book.accept(&tenant, &name("lab"), [4; 32], 2, 9),
            Err(LinkError::Replay)
        );
    }

    #[test]
    fn cross_tenant_and_stale_generation_fail_closed() {
        let mut book = LinkBook::new();
        let mut foreign = peer(1, 4);
        foreign.tenant = name("other");
        assert_eq!(
            book.register(&name("owner"), foreign),
            Err(LinkError::CrossTenant)
        );
        book.register(&name("owner"), peer(3, 4)).unwrap();
        assert_eq!(
            book.register(&name("owner"), peer(2, 4)),
            Err(LinkError::StaleGeneration)
        );
    }
}
