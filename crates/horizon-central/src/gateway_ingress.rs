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

const MAX_FIELDS: usize = 64;
const MAX_HEAD_FIELDS_BYTES: usize = 16_384;

pub struct CheckedHead {
    request: RequestKey,
    ingress: Name,
    normalized_fields_bytes: u16,
    declared_body_bytes: u64,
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
        let normalized_fields_bytes = inspect_headers(&head.headers)?;
        let declared_body_bytes = content_length(&head.headers)?;
        Ok(Self {
            request: RequestKey { host, path, method },
            ingress: peer.identity.clone(),
            normalized_fields_bytes,
            declared_body_bytes,
        })
    }

    pub fn request(&self) -> &RequestKey {
        &self.request
    }
    pub fn ingress(&self) -> &Name {
        &self.ingress
    }
    pub fn normalized_fields_bytes(&self) -> u16 {
        self.normalized_fields_bytes
    }
    pub fn declared_body_bytes(&self) -> u64 {
        self.declared_body_bytes
    }
}

fn inspect_headers(headers: &http::HeaderMap) -> Result<u16, Error> {
    if headers.len() > MAX_FIELDS {
        return Err(Error::Header);
    }
    let mut bytes = 2usize;
    for (field, value) in headers {
        let name = field.as_str();
        // No caller-controlled forwarding/identity or hop-by-hop metadata
        // enters this stricter profile. Raw headers are never returned.
        if name.starts_with("x-forwarded-")
            || matches!(
                name,
                "forwarded"
                    | "x-real-ip"
                    | "x-original-url"
                    | "x-rewrite-url"
                    | "x-http-method-override"
                    | "x-method-override"
                    | "proxy-authorization"
                    | "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "expect"
            )
        {
            return Err(Error::Header);
        }
        bytes = bytes
            .checked_add(name.len())
            .and_then(|sum| sum.checked_add(value.as_bytes().len()))
            .and_then(|sum| sum.checked_add(4))
            .ok_or(Error::Header)?;
        if bytes > MAX_HEAD_FIELDS_BYTES {
            return Err(Error::Header);
        }
    }
    u16::try_from(bytes).map_err(|_| Error::Header)
}

fn content_length(headers: &http::HeaderMap) -> Result<u64, Error> {
    let all = headers.get_all(header::CONTENT_LENGTH);
    let mut lengths = all.iter();
    let Some(length) = lengths.next() else {
        return Ok(0);
    };
    if lengths.next().is_some() {
        return Err(Error::Body);
    }
    let length = length.to_str().map_err(|_| Error::Body)?;
    if length.is_empty()
        || length.len() > 20
        || (length.len() > 1 && length.starts_with('0'))
        || !length.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Error::Body);
    }
    length.parse().map_err(|_| Error::Body)
}
