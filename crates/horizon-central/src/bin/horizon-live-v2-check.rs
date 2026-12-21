#![forbid(unsafe_code)]
//! Live local lab harness CLI for HZ-334: seeds/retires SSDB catalogue and
//! zone records over a live SSDB Unix socket and runs fail-closed live
//! Auth + SSDB + installed Mini Horizon V2 readback verification.
//!
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.

#[cfg(target_os = "linux")]
mod linux {
    use horizon_central::{
        operator_plan::pinned_auth_client,
        v2_readback::{parse_v2_preflight_output, verify_live_v2_readback},
    };
    use horizon_core::{
        advisory::OperationName,
        catalogue::{AppKey, Name, Protocol, ServiceKey, Zone, ZoneKey},
        zonal_v2::HostPin,
    };
    use horizon_store::{
        zone::{InstalledV2Observation, Registry},
        Manifest, Store,
    };
    use std::{
        collections::BTreeSet,
        env,
        io::{self, Read, Write},
        num::NonZeroU64,
        path::Path,
        process::{Command, ExitCode, Stdio},
        time::{Duration, Instant},
    };

    fn random_id() -> Option<[u8; 16]> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).ok()?;
        if id == [0u8; 16] {
            id[0] = 1;
        }
        Some(id)
    }

    fn parse_digest(s: &str) -> Option<[u8; 32]> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut digest = [0u8; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        (digest != [0u8; 32]).then_some(digest)
    }

    fn parse_protocol(raw: &str) -> Option<Protocol> {
        match raw {
            "mcp" => Some(Protocol::Mcp),
            "http" => Some(Protocol::Http),
            "custom" => Some(Protocol::Custom),
            _ => None,
        }
    }

    fn open_store(layout: &str, tenant: Name, connection: &str) -> Option<Store> {
        match layout {
            "classic" => Store::open(tenant, Path::new(connection)).ok(),
            "membership" => Store::open_membership(tenant, Path::new(connection)).ok(),
            _ => None,
        }
    }

    fn build_service_key(
        tenant: &str,
        zone: &str,
        app: &str,
        deployment: &str,
        service: &str,
    ) -> Option<(Name, ServiceKey)> {
        let tenant = Name::parse(tenant).ok()?;
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: tenant.clone(),
                    zone: Name::parse(zone).ok()?,
                },
                app: Name::parse(app).ok()?,
                deployment: Name::parse(deployment).ok()?,
            },
            service: Name::parse(service).ok()?,
        };
        Some((tenant, key))
    }

    fn build_manifest(protocol: &str, operation: &str, max_payload: &str) -> Option<Manifest> {
        let protocol = parse_protocol(protocol)?;
        let operation = OperationName::parse(operation)?;
        let max_payload_bytes = max_payload.parse::<u32>().ok()?;
        let mut operations = BTreeSet::new();
        operations.insert(operation);
        Some(Manifest {
            protocol,
            operations,
            max_payload_bytes,
        })
    }

    fn seed_catalogue(args: &[String]) -> ExitCode {
        let [layout, connection, tenant, zone, app, deployment, service, protocol, operation, max_payload, row_id] =
            args
        else {
            eprintln!("usage: seed-catalogue LAYOUT CONNECTION TENANT ZONE APP DEPLOYMENT SERVICE PROTOCOL OPERATION MAX_PAYLOAD ROW_ID");
            return ExitCode::from(2);
        };
        let (Some((tenant_name, key)), Some(manifest), Some(row), Some(req_id)) = (
            build_service_key(tenant, zone, app, deployment, service),
            build_manifest(protocol, operation, max_payload),
            row_id.parse::<u64>().ok().and_then(NonZeroU64::new),
            random_id(),
        ) else {
            eprintln!("INVALID_SEED_ARGS");
            return ExitCode::from(2);
        };
        let Some(store) = open_store(layout, tenant_name, connection) else {
            eprintln!("STORE_OPEN_FAILED");
            return ExitCode::from(4);
        };
        match store.register(req_id, row, &key, &manifest) {
            Ok(version) => {
                println!("SEEDED_CATALOGUE version={version}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("SEED_CATALOGUE_FAILED:{err:?}");
                ExitCode::from(1)
            }
        }
    }

    fn revise_catalogue(args: &[String]) -> ExitCode {
        let [layout, connection, tenant, zone, app, deployment, service, protocol, operation, max_payload] =
            args
        else {
            eprintln!("usage: revise-catalogue LAYOUT CONNECTION TENANT ZONE APP DEPLOYMENT SERVICE PROTOCOL OPERATION MAX_PAYLOAD");
            return ExitCode::from(2);
        };
        let (
            Some((tenant_name, key)),
            Some(manifest),
            Some(locate_id),
            Some(read_id),
            Some(rev_id),
        ) = (
            build_service_key(tenant, zone, app, deployment, service),
            build_manifest(protocol, operation, max_payload),
            random_id(),
            random_id(),
            random_id(),
        )
        else {
            eprintln!("INVALID_REVISE_ARGS");
            return ExitCode::from(2);
        };
        let Some(store) = open_store(layout, tenant_name, connection) else {
            eprintln!("STORE_OPEN_FAILED");
            return ExitCode::from(4);
        };
        let Ok(Some(current)) = store.read(locate_id, read_id, &key) else {
            eprintln!("REVISE_READ_MISSING");
            return ExitCode::from(1);
        };
        match store.revise(rev_id, &current, &manifest) {
            Ok(version) => {
                println!("REVISED_CATALOGUE version={version}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("REVISE_CATALOGUE_FAILED:{err:?}");
                ExitCode::from(1)
            }
        }
    }

    fn withdraw_catalogue(args: &[String]) -> ExitCode {
        let [layout, connection, tenant, zone, app, deployment, service] = args else {
            eprintln!("usage: withdraw-catalogue LAYOUT CONNECTION TENANT ZONE APP DEPLOYMENT SERVICE");
            return ExitCode::from(2);
        };
        let (Some((tenant_name, key)), Some(locate_id), Some(read_id), Some(withdraw_id)) = (
            build_service_key(tenant, zone, app, deployment, service),
            random_id(),
            random_id(),
            random_id(),
        ) else {
            eprintln!("INVALID_WITHDRAW_ARGS");
            return ExitCode::from(2);
        };
        let Some(store) = open_store(layout, tenant_name, connection) else {
            eprintln!("STORE_OPEN_FAILED");
            return ExitCode::from(4);
        };
        let Ok(Some(current)) = store.read(locate_id, read_id, &key) else {
            eprintln!("WITHDRAW_READ_MISSING");
            return ExitCode::from(1);
        };
        match store.withdraw(withdraw_id, &current) {
            Ok(version) => {
                println!("WITHDRAWN_CATALOGUE version={version}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("WITHDRAW_CATALOGUE_FAILED:{err:?}");
                ExitCode::from(1)
            }
        }
    }

    fn seed_zone(args: &[String]) -> ExitCode {
        let [connection, tenant, zone, zero_id, mini_id, row_id] = args else {
            eprintln!("usage: seed-zone CONNECTION TENANT ZONE ZERO_ID MINI_ID ROW_ID");
            return ExitCode::from(2);
        };
        let (
            Ok(tenant_name),
            Ok(zone_name),
            Ok(zero_name),
            Ok(mini_name),
            Some(row),
            Some(req_id),
        ) = (
            Name::parse(tenant),
            Name::parse(zone),
            Name::parse(zero_id),
            Name::parse(mini_id),
            row_id.parse::<u64>().ok().and_then(NonZeroU64::new),
            random_id(),
        )
        else {
            eprintln!("INVALID_ZONE_ARGS");
            return ExitCode::from(2);
        };
        let placement = Zone {
            key: ZoneKey {
                tenant: tenant_name.clone(),
                zone: zone_name,
            },
            zero_id: zero_name,
            mini_id: mini_name,
        };
        let Ok(registry) = Registry::open(tenant_name, Path::new(connection)) else {
            eprintln!("REGISTRY_OPEN_FAILED");
            return ExitCode::from(4);
        };
        match registry.register(req_id, row, &placement) {
            Ok(version) => {
                println!("SEEDED_ZONE version={version}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("SEED_ZONE_FAILED:{err:?}");
                ExitCode::from(1)
            }
        }
    }

    fn retire_zone(args: &[String]) -> ExitCode {
        let [connection, tenant, zone] = args else {
            eprintln!("usage: retire-zone CONNECTION TENANT ZONE");
            return ExitCode::from(2);
        };
        let (Ok(tenant_name), Ok(zone_name), Some(l_id), Some(r_id), Some(ret_id)) = (
            Name::parse(tenant),
            Name::parse(zone),
            random_id(),
            random_id(),
            random_id(),
        ) else {
            eprintln!("INVALID_RETIRE_ARGS");
            return ExitCode::from(2);
        };
        let key = ZoneKey {
            tenant: tenant_name.clone(),
            zone: zone_name,
        };
        let Ok(registry) = Registry::open(tenant_name, Path::new(connection)) else {
            eprintln!("REGISTRY_OPEN_FAILED");
            return ExitCode::from(4);
        };
        let Ok(Some(current)) = registry.read(l_id, r_id, &key) else {
            eprintln!("RETIRE_ZONE_MISSING");
            return ExitCode::from(1);
        };
        match registry.retire(ret_id, &current) {
            Ok(version) => {
                println!("RETIRED_ZONE version={version}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("RETIRE_ZONE_FAILED:{err:?}");
                ExitCode::from(1)
            }
        }
    }

    fn run_v2_preflight(bin: &str, config_pin: &str, config_bytes: &[u8]) -> Result<String, ExitCode> {
        let mut child = Command::new(bin)
            .arg("check-native-pinned")
            .arg(config_pin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| {
                eprintln!("V2_HOST_SPAWN_FAILED");
                ExitCode::from(4)
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(config_bytes).is_err() {
                eprintln!("V2_HOST_STDIN_FAILED");
                return Err(ExitCode::from(4));
            }
        }
        let output = child.wait_with_output().map_err(|_| {
            eprintln!("V2_HOST_WAIT_FAILED");
            ExitCode::from(4)
        })?;
        if !output.status.success() {
            eprintln!(
                "V2_HOST_PREFLIGHT_REFUSED:{}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            return Err(ExitCode::from(3));
        }
        String::from_utf8(output.stdout).map_err(|_| {
            eprintln!("V2_HOST_STDOUT_INVALID");
            ExitCode::from(3)
        })
    }

    fn verify_v2(args: &[String]) -> ExitCode {
        let [origin, audience, trust_domain, ca_pem, ca_sha256, zones_conn, tenant, zone, zero_id, mini_id, placement_rev, pinned_host_id, generation, observed_host_id, ttl_ms, mh_bin, config_pin] =
            args
        else {
            eprintln!("usage: verify-v2 ORIGIN AUDIENCE TRUST_DOMAIN CA_PEM CA_SHA256 ZONES_CONN TENANT ZONE ZERO_ID MINI_ID PLACEMENT_REV PINNED_HOST_ID GENERATION OBSERVED_HOST_ID TTL_MS MH_BIN CONFIG_PIN");
            return ExitCode::from(2);
        };
        let (
            Ok(domain_name),
            Some(ca_digest),
            Ok(tenant_name),
            Ok(zone_name),
            Ok(zero_name),
            Ok(mini_name),
            Some(placement_revision),
            Some(installation_generation),
            Ok(ttl_millis),
            Some(o0),
            Some(o1),
            Some(c0),
            Some(c1),
        ) = (
            Name::parse(trust_domain),
            parse_digest(ca_sha256),
            Name::parse(tenant),
            Name::parse(zone),
            Name::parse(zero_id),
            Name::parse(mini_id),
            placement_rev.parse::<u64>().ok().and_then(NonZeroU64::new),
            generation.parse::<u64>().ok().and_then(NonZeroU64::new),
            ttl_ms.parse::<u64>(),
            random_id(),
            random_id(),
            random_id(),
            random_id(),
        )
        else {
            eprintln!("INVALID_VERIFY_V2_ARGS");
            return ExitCode::from(2);
        };

        let mut config_bytes = Vec::new();
        if io::stdin().read_to_end(&mut config_bytes).is_err() || config_bytes.is_empty() {
            eprintln!("MISSING_V2_CONFIG_STDIN");
            return ExitCode::from(2);
        }

        let stdout = match run_v2_preflight(mh_bin, config_pin, &config_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let Ok(summary) = parse_v2_preflight_output(&stdout) else {
            eprintln!("INVALID_V2_PREFLIGHT_OUTPUT");
            return ExitCode::from(3);
        };

        let Ok(auth) = pinned_auth_client(origin, audience, domain_name, Path::new(ca_pem), &ca_digest)
        else {
            eprintln!("AUTH_CLIENT_INIT_FAILED");
            return ExitCode::from(4);
        };
        let Ok(registry) = Registry::open(tenant_name.clone(), Path::new(zones_conn)) else {
            eprintln!("REGISTRY_OPEN_FAILED");
            return ExitCode::from(4);
        };

        let zone_record = Zone {
            key: ZoneKey {
                tenant: tenant_name,
                zone: zone_name,
            },
            zero_id: zero_name,
            mini_id: mini_name,
        };
        let pin = HostPin {
            zone: &zone_record,
            placement_revision,
            native_host_id: pinned_host_id,
        };

        let result = verify_live_v2_readback(
            &auth,
            &registry,
            [o0, o1],
            [c0, c1],
            &pin,
            installation_generation,
            || {
                let now = Instant::now();
                let (observed_at, valid_until) = if ttl_millis == 0 {
                    // Explicit expired observation for negative boundary verification.
                    let past = now.checked_sub(Duration::from_secs(2)).unwrap_or(now);
                    let expired = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
                    (past, expired)
                } else {
                    (now, now + Duration::from_millis(ttl_millis))
                };
                Ok(Some(InstalledV2Observation {
                    zone: zone_record.key.clone(),
                    native_host_id: observed_host_id.clone(),
                    installation_generation,
                    observed_at,
                    valid_until,
                }))
            },
        );

        match result {
            Ok(()) => {
                println!(
                    "LIVE_V2_READBACK_OK cpu_slots={} memory_bytes={} storage_bytes={} host_id={}",
                    summary.cpu_slots, summary.memory_bytes, summary.storage_bytes, pinned_host_id
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("LIVE_V2_READBACK_FAILED:{err:?}");
                ExitCode::from(3)
            }
        }
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = env::args().skip(1).collect();
        let Some((cmd, rest)) = args.split_first() else {
            eprintln!("usage: horizon-live-v2-check <seed-catalogue|revise-catalogue|withdraw-catalogue|seed-zone|retire-zone|verify-v2> ...");
            return ExitCode::from(2);
        };
        match cmd.as_str() {
            "seed-catalogue" => seed_catalogue(rest),
            "revise-catalogue" => revise_catalogue(rest),
            "withdraw-catalogue" => withdraw_catalogue(rest),
            "seed-zone" => seed_zone(rest),
            "retire-zone" => retire_zone(rest),
            "verify-v2" => verify_v2(rest),
            _ => {
                eprintln!("unknown subcommand: {cmd}");
                ExitCode::from(2)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-live-v2-check requires Linux");
    std::process::ExitCode::from(2)
}
