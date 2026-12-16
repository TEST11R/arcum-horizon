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
}
