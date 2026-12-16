//! Pure public HTTP policy primitives. No listener, DNS, forwarding, or grants.
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputError {
    Host,
    Path,
    Method,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicHost(String);

impl PublicHost {
    /// Require one canonical ASCII DNS spelling. TLS/HTTP adapters must not
    /// infer an authority from a URL, forwarded header, IP, or implicit port.
    pub fn parse(value: &str) -> Result<Self, InputError> {
        if value.len() < 3
            || value.len() > 253
            || !value.contains('.')
            || value.parse::<IpAddr>().is_ok()
        {
            return Err(InputError::Host);
        }
        let mut last = "";
        for label in value.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || label.starts_with("xn--")
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(InputError::Host);
            }
            last = label;
        }
        // No numeric tail/alternate IPv4 syntax, private aliases, or IDN mapping.
        if !last.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || matches!(last, "local" | "localhost")
        {
            return Err(InputError::Host);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicPath(String);

impl PublicPath {
    /// This is one exact origin-form path, not a URL parser or a prefix.
    /// Query policy belongs to a later HTTP adapter. Ambiguous spellings
    /// are denied instead of decoded or normalized by multiple components.
    pub fn parse(value: &str) -> Result<Self, InputError> {
        if value == "/" {
            return Ok(Self(value.to_owned()));
        }
        let path = value.strip_prefix('/').ok_or(InputError::Path)?;
        if value.len() > 1024
            || path.split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
                    })
            })
        {
            return Err(InputError::Path);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PublicMethod {
    Get,
    Head,
    Options,
    Post,
    Put,
    Patch,
    Delete,
}

impl PublicMethod {
    pub fn parse(value: &str) -> Result<Self, InputError> {
        Ok(match value {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "OPTIONS" => Self::Options,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            _ => return Err(InputError::Method),
        })
    }

    pub fn read_candidate_only(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

/// Exact route lookup coordinates, including the method. HEAD or OPTIONS
/// never inherit GET bindings.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RequestKey {
    pub host: PublicHost,
    pub path: PublicPath,
    pub method: PublicMethod,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_must_be_one_canonical_ascii_authority() {
        assert_eq!(
            PublicHost::parse("api.example.test").unwrap().as_str(),
            "api.example.test"
        );
        for invalid in [
            "API.example.test",
            "api.example.test.",
            "api.example.test:443",
            "http://api.example.test",
            "user@api.example.test",
            ".example.test",
            "a..test",
            "-a.test",
            "a-.test",
            "127.0.0.1",
            "0x7f.1",
            "0x7f.0x1",
            "0177.0x1",
            "[::1]",
            "localhost",
            "arcum.local",
            "xn--bcher-kva.test",
            "bücher.test",
            "api.example.test\n",
            "*.example.test",
        ] {
            assert_eq!(
                PublicHost::parse(invalid),
                Err(InputError::Host),
                "{invalid}"
            );
        }
    }
    #[test]
    fn request_paths_and_methods_are_exact_and_unambiguous() {
        assert_eq!(PublicPath::parse("/").unwrap().as_str(), "/");
        assert_eq!(
            PublicPath::parse("/v1/Books-01").unwrap().as_str(),
            "/v1/Books-01"
        );
        for invalid in [
            "",
            "*",
            "https://a.test/x",
            "/a/",
            "//a",
            "/a/./b",
            "/a/../b",
            "/a%2fb",
            "/a?b",
            "/a#b",
            "/a\\b",
            "/bücher",
            "/a b",
        ] {
            assert_eq!(
                PublicPath::parse(invalid),
                Err(InputError::Path),
                "{invalid}"
            );
        }
        assert_ne!(PublicMethod::parse("GET"), PublicMethod::parse("HEAD"));
        assert_eq!(PublicMethod::parse("TRACE"), Err(InputError::Method));
        assert_eq!(PublicMethod::parse("CONNECT"), Err(InputError::Method));
        assert_eq!(PublicMethod::parse("get"), Err(InputError::Method));
        assert!(!PublicMethod::Put.read_candidate_only());
    }
}
