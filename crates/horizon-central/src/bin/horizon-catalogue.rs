#![forbid(unsafe_code)]
//! Local application entry point to the authenticated, native catalogue.
#[cfg(target_os = "linux")]
mod linux {
    use horizon_auth::Proofs;
    use horizon_central::{
        operator_plan::pinned_auth_client, panel_document::respond_to_named_panel, Catalogue,
        NamedCatalogueRead, ReadError,
    };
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

    const USAGE: &str = "usage: horizon-catalogue ORIGIN AUDIENCE TRUST_DOMAIN CA_PEM CA_SHA256 CONNECTION classic|membership TENANT PRINCIPAL ZONE APP DEPLOYMENT SERVICE mcp|http|custom OPERATION REVISION PAYLOAD_BYTES\n       horizon-catalogue --panel ORIGIN AUDIENCE TRUST_DOMAIN CA_PEM CA_SHA256 CONNECTION classic|membership TENANT PRINCIPAL ZONE APP DEPLOYMENT SERVICE";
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
        let (panel, parameters) = match args.split_first() {
            Some((flag, rest)) if flag == "--panel" => (true, rest),
            _ => (false, args.as_slice()),
        };
        let [origin, audience, domain, ca, ca_digest, connection, layout, tenant, principal, zone, app, deployment, service, tail @ ..] =
            parameters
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
        )
        else {
            return usage();
        };
        let operation = match (panel, tail) {
            (true, []) => None,
            (false, [protocol, operation, revision, payload]) => {
                let protocol = match protocol.to_str() {
                    Some("mcp") => Protocol::Mcp,
                    Some("http") => Protocol::Http,
                    Some("custom") => Protocol::Custom,
                    _ => return usage(),
                };
                let (Some(operation), Some(revision), Some(payload)) = (
                    operation.to_str().and_then(OperationName::parse),
                    argument_number(revision),
                    argument_number(payload),
                ) else {
                    return usage();
                };
                Some((protocol, operation, revision, payload))
            }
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
        let selection = operation
            .as_ref()
            .map(
                |(protocol, operation, revision, payload_bytes)| OperationSelection {
                    key: &key,
                    operation,
                    protocol: *protocol,
                    revision: *revision,
                    payload_bytes: *payload_bytes,
                },
            );
        if selection.as_ref().is_some_and(|s| !s.is_well_formed()) {
            return usage();
        }
        let Some(ca_digest) = ca_digest.to_str().and_then(parse_digest) else {
            return usage();
        };
        let Some(frame) = read_credentials() else {
            eprintln!("Invalid credential input: use protected stdin, not a terminal.");
            return ExitCode::from(2);
        };
        let Some([token, introspect, authorize]) = credentials(&frame) else {
            eprintln!("Invalid credential framing.");
            return ExitCode::from(2);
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
        if panel {
            let request = http::Request::get("/horizon/services")
                .body(())
                .expect("fixed route");
            let reads = [NamedCatalogueRead {
                key: &key,
                proofs: proof,
            }];
            let response =
                respond_to_named_panel(&catalogue, &request, Some((token, &principal, &reads)));
            return match response.status() {
                http::StatusCode::OK => {
                    let mut out = io::stdout().lock();
                    if out
                        .write_all(response.body().as_bytes())
                        .and_then(|()| out.flush())
                        .is_ok()
                    {
                        ExitCode::SUCCESS
                    } else {
                        unavailable()
                    }
                }
                http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN => {
                    eprintln!("CATALOGUE_DENIED");
                    ExitCode::from(3)
                }
                _ => unavailable(),
            };
        }
        let Some(selection) = selection else {
            return usage();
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
