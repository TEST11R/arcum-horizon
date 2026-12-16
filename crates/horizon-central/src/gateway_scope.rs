//! Canonical exact resource derivation for local gateway administration.
//! Does not issue, expand, or verify an authorization grant.
use horizon_core::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod},
    gateway_fence::RouteKey,
};
use ring::digest::{Context, SHA256};

pub fn domain_scope(owner: &Name, host: &PublicHost) -> [u8; 32] {
    scope(owner, host, None)
}

pub fn route_scope(owner: &Name, host: &PublicHost, route: &RouteKey) -> [u8; 32] {
    scope(owner, host, Some(route))
}

/// Serving authorization is distinct from route management. Bind the
/// configured application policy to the exact approved manifest and owner.
pub fn access_scope(owner: &Name, manifest_digest: [u8; 32], policy: &Name) -> [u8; 32] {
    let mut hash = Context::new(&SHA256);
    hash.update(b"HZGACS01");
    framed(&mut hash, owner.as_str());
    hash.update(&manifest_digest);
    framed(&mut hash, policy.as_str());
    hash.finish().as_ref().try_into().unwrap()
}

fn scope(owner: &Name, host: &PublicHost, route: Option<&RouteKey>) -> [u8; 32] {
    let mut hash = Context::new(&SHA256);
    hash.update(if route.is_some() {
        b"HZGAUTR1"
    } else {
        b"HZGAUTD1"
    });
    framed(&mut hash, owner.as_str());
    framed(&mut hash, host.as_str());
    if let Some(route) = route {
        let method = match route.method {
            PublicMethod::Get => 1,
            PublicMethod::Head => 2,
            PublicMethod::Options => 3,
            PublicMethod::Post => 4,
            PublicMethod::Put => 5,
            PublicMethod::Patch => 6,
            PublicMethod::Delete => 7,
        };
        hash.update(&[method]);
        framed(&mut hash, route.path.as_str());
    }
    hash.finish().as_ref().try_into().unwrap()
}

fn framed(hash: &mut Context, field: &str) {
    // All three incoming types cap their strings at 1024 ASCII bytes.
    hash.update(&(field.len() as u16).to_be_bytes());
    hash.update(field.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::gateway::PublicPath;

    #[test]
    fn domain_and_route_resources_do_not_alias_owner_host_method_or_path() {
        let owner = Name::parse("a").unwrap();
        let foreign = Name::parse("b").unwrap();
        let host = PublicHost::parse("shop.example.test").unwrap();
        let sibling = PublicHost::parse("other.example.test").unwrap();
        let get = RouteKey {
            method: PublicMethod::Get,
            path: PublicPath::parse("/x").unwrap(),
        };
        let expected = route_scope(&owner, &host, &get);
        assert_ne!(expected, domain_scope(&owner, &host));
        assert_ne!(expected, route_scope(&foreign, &host, &get));
        assert_ne!(expected, route_scope(&owner, &sibling, &get));
        assert_ne!(
            expected,
            route_scope(
                &owner,
                &host,
                &RouteKey {
                    method: PublicMethod::Head,
                    ..get.clone()
                }
            )
        );
        assert_ne!(
            expected,
            route_scope(
                &owner,
                &host,
                &RouteKey {
                    path: PublicPath::parse("/x/y").unwrap(),
                    ..get
                }
            )
        );
    }
}
