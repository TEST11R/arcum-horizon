#![forbid(unsafe_code)]
//! Local application entry point to the authenticated, native catalogue.
#[cfg(target_os = "linux")]
mod linux {
    use horizon_auth::Proofs;
    use horizon_central::{operator_plan::pinned_auth_client, Catalogue, ReadError};
    use horizon_core::{
        advisory::{OperationName, OperationSelection},
        catalogue::{AppKey, Name, Protocol, ServiceKey, ZoneKey},
    };
    use std::{
        env,
        ffi::OsStr,
        io::{self, IsTerminal, Read, Write},
        path::Path,
        process::ExitCode,
    };

    const USAGE: &str = "usage: horizon-catalogue ORIGIN AUDIENCE TRUST_DOMAIN CA_PEM CA_SHA256 CONNECTION classic|membership TENANT PRINCIPAL ZONE APP DEPLOYMENT SERVICE mcp|http|custom OPERATION REVISION PAYLOAD_BYTES";
    const LIMITS: [usize; 3] = [512, 8192, 8192];

    fn read_credentials() -> Option<String> {
        let input = io::stdin();
        if input.is_terminal() {
            return None;
        }
        let max = LIMITS.iter().sum::<usize>() + LIMITS.len();
        let mut bytes = Vec::new();
        input
            .lock()
            .take((max + 1) as u64)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > max {
            return None;
        }
        String::from_utf8(bytes).ok()
    }

    fn credentials(frame: &str) -> Option<[&str; 3]> {
        let mut lines = frame.strip_suffix('\n')?.split('\n');
        let items = [lines.next()?, lines.next()?, lines.next()?];
        if lines.next().is_some()
            || items[1] == items[2]
            || items.iter().zip(LIMITS).any(|(v, max)| {
                v.is_empty()
                    || v.len() > max
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
            })
        {
            return None;
        }
        Some(items)
    }

    fn parse_digest(s: &str) -> Option<[u8; 32]> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut digest = [0; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        (digest != [0; 32]).then_some(digest)
    }

    fn argument_number<T: std::str::FromStr>(arg: &OsStr) -> Option<T> {
        let s = arg.to_str()?;
        if s.is_empty()
            || (s.len() > 1 && s.starts_with('0'))
            || !s.bytes().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        s.parse().ok()
    }

    fn unavailable() -> ExitCode {
        eprintln!("CATALOGUE_UNAVAILABLE");
        ExitCode::from(4)
    }

    pub fn main() -> ExitCode {
        let args: Vec<_> = env::args_os().skip(1).take(18).collect();
        let usage = || {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        };
        let [origin, audience, domain, ca, ca_digest, connection, layout, tenant, principal, zone, app, deployment, service, protocol, operation, revision, payload] =
            args.as_slice()
        else {
            return usage();
        };
        let name = |s: &OsStr| Name::parse(s.to_str()?).ok();
        let (
            Some(origin),
            Some(audience),
            Some(domain),
            Some(tenant),
            Some(principal),
            Some(zone),
            Some(app),
            Some(deployment),
            Some(service),
            Some(operation),
            Some(revision),
            Some(payload_bytes),
        ) = (
            origin.to_str(),
            audience.to_str(),
            name(domain),
            name(tenant),
            name(principal),
            name(zone),
            name(app),
            name(deployment),
            name(service),
            operation.to_str().and_then(OperationName::parse),
            argument_number(revision),
            argument_number(payload),
        )
        else {
            return usage();
        };
        let protocol = match protocol.to_str() {
            Some("mcp") => Protocol::Mcp,
            Some("http") => Protocol::Http,
            Some("custom") => Protocol::Custom,
            _ => return usage(),
        };
        let is_membership = match layout.to_str() {
            Some("classic") => false,
            Some("membership") => true,
            _ => return usage(),
        };
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: tenant.clone(),
                    zone,
                },
                app,
                deployment,
            },
            service,
        };
        let selection = OperationSelection {
            key: &key,
            operation: &operation,
            protocol,
            revision,
            payload_bytes,
        };
        if !selection.is_well_formed() {
            return usage();
        }
        let Some(frame) = read_credentials() else {
            eprintln!("Invalid credential input: use protected stdin, not a terminal.");
            return ExitCode::from(2);
        };
        let Some([token, introspect, authorize]) = credentials(&frame) else {
            eprintln!("Invalid credential framing.");
            return ExitCode::from(2);
        };
        let Some(ca_digest) = ca_digest.to_str().and_then(parse_digest) else {
            return usage();
        };
        let Ok(auth) = pinned_auth_client(origin, audience, domain, Path::new(ca), &ca_digest)
        else {
            return unavailable();
        };
        let catalogue = if is_membership {
            Catalogue::open_membership(tenant, auth, connection)
        } else {
            Catalogue::open(tenant, auth, connection)
        };
        let Ok(catalogue) = catalogue else {
            return unavailable();
        };
        let proof = Proofs {
            introspect: Some(introspect),
            authorize: Some(authorize),
        };
        match catalogue.lookup_operation(token, &principal, selection, proof) {
            Ok(Some(listed)) => {
                let mut out = io::stdout().lock();
                if writeln!(out, "LISTED revision={}", listed.revision())
                    .and_then(|()| out.flush())
                    .is_ok()
                {
                    ExitCode::SUCCESS
                } else {
                    unavailable()
                }
            }
            Ok(None) => ExitCode::from(1),
            Err(ReadError::Denied) => {
                eprintln!("CATALOGUE_DENIED");
                ExitCode::from(3)
            }
            Err(ReadError::Unavailable) => unavailable(),
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-catalogue requires Linux");
    std::process::ExitCode::from(2)
}
