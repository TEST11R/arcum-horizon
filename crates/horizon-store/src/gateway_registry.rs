//! Exact row encoding for the private central gateway reservation table.
//! Neither data held here nor this codec grants publication or access.
use super::Error;
use horizon_core::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod, PublicPath},
    gateway_fence::{Claim, GatewayFence, RouteFence, RouteKey, MAX_FENCE_PATH, MAX_ROUTE_FENCES},
};
use libssdb::client::{Scalar, ScalarRef};

pub const TABLE: &str = "horizon-gateway";
pub const SCHEMA: [&str; 7] = [
    "!text", "text", "integer", "integer", "integer", "boolean", "bytes",
];
const WIRE: &[u8; 8] = b"HZGATE01";
const FIXED_ROUTE_BYTES: usize = 44;
const MAX_BYTES: usize = 9 + MAX_ROUTE_FENCES * (FIXED_ROUTE_BYTES + MAX_FENCE_PATH);

/// Stable exact row image; bind it only through the native private enrollment.
pub fn encode(fence: &GatewayFence) -> Result<Vec<u8>, Error> {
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

pub fn values<'a>(fence: &'a GatewayFence, encoded: &'a [u8]) -> Result<[ScalarRef<'a>; 7], Error> {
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

pub fn decode(host: &PublicHost, owner: &Name, scalars: &[Scalar]) -> Result<GatewayFence, Error> {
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
