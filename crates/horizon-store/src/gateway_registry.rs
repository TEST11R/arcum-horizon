//! Exact row encoding for the private central gateway reservation table.
//! Neither data held here nor this codec grants publication or access.
use super::{ensure_origin, mutation, open_private_table, read_error, Error};
use horizon_core::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod, PublicPath},
    gateway_fence::{
        self, Claim, GatewayFence, RouteFence, RouteKey, MAX_FENCE_PATH, MAX_ROUTE_FENCES,
    },
};
use libssdb::client::{decode_scalars, Operation, Outcome, Scalar, ScalarRef, Session};
use std::{num::NonZeroU64, path::Path, sync::Arc};

pub const TABLE: &str = "horizon-gateway";
pub const SCHEMA: [&str; 7] = [
    "!text", "text", "integer", "integer", "integer", "boolean", "bytes",
];
const WIRE: &[u8; 8] = b"HZGATE01";
const FIXED_ROUTE_BYTES: usize = 44;
const MAX_BYTES: usize = 9 + MAX_ROUTE_FENCES * (FIXED_ROUTE_BYTES + MAX_FENCE_PATH);

const COLUMNS: [u8; 7] = [0, 1, 2, 3, 4, 5, 6];

/// Operator-local private registry. Its dedicated enrollment must not be
/// exposed to applications. Central must separately authorize each request.
pub struct GatewayRegistry {
    origin: Arc<()>,
    session: Session,
}

pub struct Reservation<'a> {
    pub host: PublicHost,
    pub owner: &'a Name,
    pub proof_revision: u64,
    pub verified_until_ms: u64,
}

pub struct StoredFence {
    origin: Arc<()>,
    row: NonZeroU64,
    version: NonZeroU64,
    state: GatewayFence,
}

impl StoredFence {
    pub fn state(&self) -> &GatewayFence {
        &self.state
    }
}

pub enum Transition {
    Publish {
        route: RouteKey,
        revision: u64,
        digest: [u8; 32],
    },
    Withdraw {
        route: RouteKey,
        revision: u64,
    },
    Renew {
        proof_revision: u64,
        verified_until_ms: u64,
    },
    Revoke,
}

impl GatewayRegistry {
    pub fn open(endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            origin: Arc::new(()),
            session: open_private_table(endpoint, TABLE, SCHEMA.len())?,
        })
    }

    /// The hostname alone is the native unique key, so two owners cannot
    /// reserve the same hostname in one registry by changing the owner.
    /// The operator must supply authorized, current control evidence.
    pub fn reserve(
        &self,
        lookup_id: [u8; 16],
        id: [u8; 16],
        row: NonZeroU64,
        reservation: Reservation<'_>,
        now_ms: u64,
    ) -> Result<u64, Error> {
        self.reserve_with_guard(lookup_id, id, row, reservation, now_ms, || true)
    }

    /// Recheck the local authorization after Locate, before Insert.
    pub fn reserve_with_guard(
        &self,
        lookup_id: [u8; 16],
        id: [u8; 16],
        row: NonZeroU64,
        reservation: Reservation<'_>,
        now_ms: u64,
        guard: impl FnOnce() -> bool,
    ) -> Result<u64, Error> {
        request_id(lookup_id)?;
        request_id(id)?;
        if lookup_id == id {
            return Err(Error::Rejected);
        }
        // Native Locate requires the durable unique index. A malformed
        // seven-column table must fail before the first mutation. This
        // precheck is not the race fence; the native unique insert is.
        if self
            .session
            .locate(lookup_id, 0, ScalarRef::Text(reservation.host.as_str()))
            .map_err(read_error)?
            .is_some()
        {
            return Err(Error::Rejected);
        }
        let state = GatewayFence::reserve(
            reservation.host,
            reservation.owner.clone(),
            reservation.proof_revision,
            reservation.verified_until_ms,
            now_ms,
        )
        .map_err(transition_error)?;
        let encoded = encode(&state)?;
        require_current(guard)?;
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &values(&state, &encoded)?,
            },
        ))
    }

    pub fn read(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        host: &PublicHost,
        owner: &Name,
    ) -> Result<Option<StoredFence>, Error> {
        request_id(locate_id)?;
        request_id(read_id)?;
        if locate_id == read_id {
            return Err(Error::Rejected);
        }
        let Some(row) = self
            .session
            .locate(locate_id, 0, ScalarRef::Text(host.as_str()))
            .map_err(read_error)?
        else {
            return Ok(None);
        };
        let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
        let Outcome::Data { version, bytes } = self
            .session
            .read(read_id, row.get(), &COLUMNS)
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        let version = NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?;
        let state = decode(host, owner, &decode_scalars(&bytes).map_err(read_error)?)?;
        Ok(Some(StoredFence {
            origin: self.origin.clone(),
            row,
            version,
            state,
        }))
    }

    /// One exact-version update: domain revoke disables every route from
    /// this image. Unknown writes are never automatically retried.
    pub fn apply(
        &self,
        id: [u8; 16],
        current: &StoredFence,
        action: Transition,
        now_ms: u64,
    ) -> Result<u64, Error> {
        self.apply_with_guard(id, current, action, now_ms, || true)
    }

    /// Recheck local expiry directly before preparing the native send.
    pub fn apply_with_guard(
        &self,
        id: [u8; 16],
        current: &StoredFence,
        action: Transition,
        now_ms: u64,
        guard: impl FnOnce() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &current.origin)?;
        let next = apply_transition(&current.state, action, now_ms)?;
        let encoded = encode(&next)?;
        require_current(guard)?;
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: current.row.get(),
                version: current.version.get(),
                values: &values(&next, &encoded)?,
            },
        ))
    }
}

fn require_current(guard: impl FnOnce() -> bool) -> Result<(), Error> {
    if !guard() {
        return Err(Error::Scope);
    }
    Ok(())
}

fn request_id(value: [u8; 16]) -> Result<(), Error> {
    if value == [0; 16] {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn apply_transition(
    state: &GatewayFence,
    action: Transition,
    now_ms: u64,
) -> Result<GatewayFence, Error> {
    match action {
        Transition::Publish {
            route,
            revision,
            digest,
        } => state.publish(route, revision, digest, now_ms),
        Transition::Withdraw { route, revision } => state.withdraw(&route, revision, now_ms),
        Transition::Renew {
            proof_revision,
            verified_until_ms,
        } => state.renew(proof_revision, verified_until_ms, now_ms),
        Transition::Revoke => state.revoke(),
    }
    .map_err(transition_error)
}

fn transition_error(error: gateway_fence::Error) -> Error {
    match error {
        gateway_fence::Error::Invalid => Error::InvalidManifest,
        gateway_fence::Error::Inactive => Error::Withdrawn,
        _ => Error::Rejected,
    }
}

/// Stable exact row image; bind it only through the native private enrollment.
fn encode(fence: &GatewayFence) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(MAX_BYTES);
    out.extend_from_slice(WIRE);
    out.push(u8::try_from(fence.routes().len()).map_err(|_| Error::Schema)?);
    for route in fence.routes() {
        out.push(method_id(route.key.method));
        let path = route.key.path.as_str().as_bytes();
        let len = u16::try_from(path.len()).map_err(|_| Error::Schema)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&route.revision.to_be_bytes());
        out.push(u8::from(route.revoked));
        out.extend_from_slice(&route.config_digest);
    }
    Ok(out)
}

fn values<'a>(fence: &'a GatewayFence, encoded: &'a [u8]) -> Result<[ScalarRef<'a>; 7], Error> {
    let claim = fence.claim();
    let positive = |value| i64::try_from(value).map_err(|_| Error::Schema);
    Ok([
        ScalarRef::Text(claim.host.as_str()),
        ScalarRef::Text(claim.owner.as_str()),
        ScalarRef::Integer(positive(claim.revision)?),
        ScalarRef::Integer(positive(claim.proof_revision)?),
        ScalarRef::Integer(positive(claim.verified_until_ms)?),
        ScalarRef::Boolean(claim.revoked),
        ScalarRef::Bytes(encoded),
    ])
}

fn decode(host: &PublicHost, owner: &Name, scalars: &[Scalar]) -> Result<GatewayFence, Error> {
    let [Scalar::Text(found_host), Scalar::Text(found_owner), Scalar::Integer(revision), Scalar::Integer(proof_revision), Scalar::Integer(expires), Scalar::Boolean(revoked), Scalar::Bytes(blob)] =
        scalars
    else {
        return Err(Error::Schema);
    };
    if found_host != host.as_str() || found_owner != owner.as_str() {
        return Err(Error::Scope);
    }
    if blob.len() > MAX_BYTES || !blob.starts_with(WIRE) {
        return Err(Error::Schema);
    }
    let mut input = &blob[WIRE.len()..];
    let count = usize::from(take::<1>(&mut input)?[0]);
    if count > MAX_ROUTE_FENCES {
        return Err(Error::Schema);
    }
    let mut routes: Vec<RouteFence> = Vec::with_capacity(count);
    for _ in 0..count {
        let method = parse_method(take::<1>(&mut input)?[0])?;
        let len = usize::from(u16::from_be_bytes(take(&mut input)?));
        if len == 0 || len > MAX_FENCE_PATH {
            return Err(Error::Schema);
        }
        let (path, rest) = input.split_at_checked(len).ok_or(Error::Schema)?;
        input = rest;
        let path = std::str::from_utf8(path).map_err(|_| Error::Schema)?;
        let key = RouteKey {
            method,
            path: PublicPath::parse(path).map_err(|_| Error::Schema)?,
        };
        if routes.last().is_some_and(|last| last.key >= key) {
            return Err(Error::Schema);
        }
        let revision = u64::from_be_bytes(take(&mut input)?);
        let revoked = match take::<1>(&mut input)?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::Schema),
        };
        routes.push(RouteFence {
            key,
            revision,
            revoked,
            config_digest: take(&mut input)?,
        });
    }
    if !input.is_empty() {
        return Err(Error::Schema);
    }
    let positive = |value| u64::try_from(value).map_err(|_| Error::Schema);
    GatewayFence::restore(
        Claim {
            host: host.clone(),
            owner: owner.clone(),
            revision: positive(*revision)?,
            proof_revision: positive(*proof_revision)?,
            verified_until_ms: positive(*expires)?,
            revoked: *revoked,
        },
        &routes,
    )
    .map_err(|_| Error::Schema)
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (front, rest) = input.split_at_checked(N).ok_or(Error::Schema)?;
    *input = rest;
    front.try_into().map_err(|_| Error::Schema)
}

fn method_id(method: PublicMethod) -> u8 {
    match method {
        PublicMethod::Get => 1,
        PublicMethod::Head => 2,
        PublicMethod::Options => 3,
        PublicMethod::Post => 4,
        PublicMethod::Put => 5,
        PublicMethod::Patch => 6,
        PublicMethod::Delete => 7,
    }
}

fn parse_method(id: u8) -> Result<PublicMethod, Error> {
    match id {
        1 => Ok(PublicMethod::Get),
        2 => Ok(PublicMethod::Head),
        3 => Ok(PublicMethod::Options),
        4 => Ok(PublicMethod::Post),
        5 => Ok(PublicMethod::Put),
        6 => Ok(PublicMethod::Patch),
        7 => Ok(PublicMethod::Delete),
        _ => Err(Error::Schema),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> GatewayFence {
        let host = PublicHost::parse("shop.example.test").unwrap();
        let owner = Name::parse("tenant-a").unwrap();
        GatewayFence::reserve(host, owner, 1, 100, 10).unwrap()
    }

    fn route(method: PublicMethod, path: &str) -> RouteKey {
        RouteKey {
            method,
            path: PublicPath::parse(path).unwrap(),
        }
    }

    fn native_values(state: &GatewayFence, blob: Vec<u8>) -> Vec<Scalar> {
        let claim = state.claim();
        vec![
            Scalar::Text(claim.host.as_str().into()),
            Scalar::Text(claim.owner.as_str().into()),
            Scalar::Integer(i64::try_from(claim.revision).unwrap()),
            Scalar::Integer(i64::try_from(claim.proof_revision).unwrap()),
            Scalar::Integer(i64::try_from(claim.verified_until_ms).unwrap()),
            Scalar::Boolean(claim.revoked),
            Scalar::Bytes(blob),
        ]
    }

    #[test]
    fn codec_preserves_owner_exact_order_route_tombstones_and_bounds() {
        let a = route(PublicMethod::Get, "/a");
        let b = route(PublicMethod::Post, "/b");
        let fence = state()
            .publish(b, 1, [1; 32], 10)
            .unwrap()
            .publish(a.clone(), 1, [2; 32], 10)
            .unwrap()
            .withdraw(&a, 2, 11)
            .unwrap();
        let host = &fence.claim().host;
        let owner = &fence.claim().owner;
        let blob = encode(&fence).unwrap();
        assert_eq!(
            decode(host, owner, &native_values(&fence, blob.clone())),
            Ok(fence.clone())
        );
        assert_eq!(
            decode(
                host,
                &Name::parse("other").unwrap(),
                &native_values(&fence, blob.clone())
            ),
            Err(Error::Scope)
        );
        for offset in [0, 8, 9, 14] {
            let mut changed = blob.clone();
            changed[offset] = 255;
            assert!(decode(host, owner, &native_values(&fence, changed)).is_err());
        }
        assert!(decode(
            host,
            owner,
            &native_values(&fence, [blob.as_slice(), &[0]].concat())
        )
        .is_err());
        let boundary = WIRE.len() + 1 + FIXED_ROUTE_BYTES + 2;
        let shuffled = [&blob[..9], &blob[boundary..], &blob[9..boundary]].concat();
        assert!(decode(host, owner, &native_values(&fence, shuffled)).is_err());
    }

    #[test]
    fn one_domain_revocation_suppresses_every_previously_published_pointer() {
        let a = route(PublicMethod::Get, "/a");
        let b = route(PublicMethod::Post, "/b");
        let active = state()
            .publish(a.clone(), 1, [1; 32], 10)
            .unwrap()
            .publish(b.clone(), 1, [2; 32], 10)
            .unwrap();
        let saved = apply_transition(&active, Transition::Revoke, 15).unwrap();
        let roundtrip = decode(
            &saved.claim().host,
            &saved.claim().owner,
            &native_values(&saved, encode(&saved).unwrap()),
        )
        .unwrap();
        assert_eq!(roundtrip.routes().len(), 2);
        assert_eq!(roundtrip.active_route(&a, 16), None);
        assert_eq!(roundtrip.active_route(&b, 16), None);
        assert_eq!(request_id([0; 16]), Err(Error::Rejected));
    }
}
