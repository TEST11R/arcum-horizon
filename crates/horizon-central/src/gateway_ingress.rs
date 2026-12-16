//! Conservative ingress metadata validation over the pinned HTTP types.
//! No raw wire parser, listener, body buffering, or request forwarding.
use horizon_core::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod, PublicPath, RequestKey},
};
use http::{header, request::Parts, Version};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    RequestTarget,
    Authority,
    TrustedIngress,
    Header,
    Body,
    Deadline,
    Policy,
}

/// Local TLS/session facts supplied by an independently authenticated
/// transport adapter. Never construct them from request fields or headers.
pub struct TrustedIngress {
    identity: Name,
    tls_host: PublicHost,
}

impl TrustedIngress {
    pub fn from_authenticated_tls(identity: Name, tls_host: PublicHost) -> Self {
        Self { identity, tls_host }
    }

    pub fn identity(&self) -> &Name {
        &self.identity
    }
}

pub struct CheckedHead {
    request: RequestKey,
}

impl CheckedHead {
    /// Accept only the current strictly bounded HTTP/1.1 origin-form slice.
    /// HTTP/2, CONNECT, imported query policy, and upgrades are not enabled.
    pub fn parse(head: &Parts, peer: &TrustedIngress) -> Result<Self, Error> {
        if head.version != Version::HTTP_11
            || head.uri.scheme().is_some()
            || head.uri.authority().is_some()
            || head.uri.query().is_some()
        {
            return Err(Error::RequestTarget);
        }
        let path = PublicPath::parse(head.uri.path()).map_err(|_| Error::RequestTarget)?;
        let method = PublicMethod::parse(head.method.as_str()).map_err(|_| Error::RequestTarget)?;
        let hosts = head.headers.get_all(header::HOST);
        let mut hosts = hosts.iter();
        let host = hosts.next().ok_or(Error::Authority)?;
        if hosts.next().is_some() {
            return Err(Error::Authority);
        }
        let host = PublicHost::parse(host.to_str().map_err(|_| Error::Authority)?)
            .map_err(|_| Error::Authority)?;
        if host != peer.tls_host {
            return Err(Error::TrustedIngress);
        }
        Ok(Self {
            request: RequestKey { host, path, method },
        })
    }

    pub fn request(&self) -> &RequestKey {
        &self.request
    }
}
