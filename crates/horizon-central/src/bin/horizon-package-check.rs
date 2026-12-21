#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
use horizon_central::deployment::ReleasePaths;

#[cfg(target_os = "linux")]
fn arguments(args: &[std::ffi::OsString]) -> Option<([u8; 32], u64, ReleasePaths<'_>)> {
    use std::path::Path;
    let [seq, key, manifest, signature, ssdb, auth] = args else {
        return None;
    };
    let sequence = sequence_value(seq)?;
    let pubkey = key_value(key)?;
    Some((
        pubkey,
        sequence,
        ReleasePaths {
            manifest: Path::new(manifest),
            signature: Path::new(signature),
            ssdb_binary: Path::new(ssdb),
            auth_binary: Path::new(auth),
        },
    ))
}

#[cfg(target_os = "linux")]
fn sequence_value(seq: &std::ffi::OsString) -> Option<u64> {
    let value = seq.to_str()?;
    if value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[cfg(target_os = "linux")]
fn inspect_preparation(args: &[std::ffi::OsString], json: bool) -> ExitCode {
    use horizon_central::release_staging::inspect_sandbox_preparation;
    use std::path::Path;
    let usage = || {
        eprintln!("usage: horizon-package-check --sandbox-preparation-check[-json] ROOT ID SEQUENCE KEY MANIFEST_SHA256");
        ExitCode::from(2)
    };
    let [root, id, sequence, key, manifest] = args else {
        return usage();
    };
    let id = id
        .to_str()
        .filter(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .and_then(|id| u128::from_str_radix(id, 16).ok());
    let (Some(id), Some(sequence), Some(key), Some(manifest)) = (
        id,
        sequence_value(sequence),
        key_value(key),
        key_value(manifest),
    ) else {
        return usage();
    };
    match inspect_sandbox_preparation(Path::new(root), id, &key, sequence, manifest) {
        Ok(verified) => {
            if json {
                // All interpolated values have fixed decimal/hex alphabets.
                // Keep the sequence as a string to preserve the full u64 in
                // readers whose JSON numbers are IEEE-754 doubles.
                print!(
                    "{{\"format\":\"horizon.sandbox-preparation.v1\",\"sequence\":\"{}\",\"manifest_sha256\":\"",
                    verified.sequence
                );
                print_digest(verified.manifest);
                println!(
                    "\",\"preparation_id\":\"{:032x}\",\"observation\":\"visible_only\"}}",
                    verified.id
                );
            } else {
                print!(
                    "SANDBOX_PREPARATION_VISIBLE sequence={} manifest_sha256=",
                    verified.sequence
                );
                print_digest(verified.manifest);
                println!(
                    " preparation_id={:032x}; NO ADOPTION, ACTIVATION OR DURABILITY CLAIM",
                    verified.id
                );
            }
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("SANDBOX_PREPARATION_UNVERIFIED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn key_value(key: &std::ffi::OsString) -> Option<[u8; 32]> {
    let key = key.to_str()?.as_bytes();
    if key.len() != 64 {
        return None;
    }
    let mut pubkey = [0; 32];
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    for (out, pair) in pubkey.iter_mut().zip(key.as_chunks::<2>().0) {
        *out = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    if pubkey == [0; 32] {
        return None;
    }
    Some(pubkey)
}

#[cfg(target_os = "linux")]
fn print_digest(digest: [u8; 32]) {
    for byte in digest {
        print!("{byte:02x}");
    }
}

#[cfg(target_os = "linux")]
fn bundle(args: &[std::ffi::OsString]) -> ExitCode {
    use horizon_central::collector_package::{check_staged_bundle, CollectorPaths};
    use std::path::Path;
    let [base @ .., sentinel_key, manifest, signature, binary] = args else {
        return bundle_usage();
    };
    let Some((base_key, seq, release)) = arguments(base) else {
        return bundle_usage();
    };
    let Some(sentinel_key) = key_value(sentinel_key) else {
        return bundle_usage();
    };
    let companion = CollectorPaths {
        manifest: Path::new(manifest),
        signature: Path::new(signature),
        binary: Path::new(binary),
    };
    match check_staged_bundle(release, &base_key, seq, companion, &sentinel_key) {
        Ok(report) => {
            print!("SIGNED_BUNDLE_STAGING_ONLY sequence={seq} base_manifest_sha256=");
            print_digest(report.base_manifest);
            print!(" companion_elf_sha256=");
            print_digest(report.companion_elf);
            println!("; NO INSTALL OR STARTUP");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("BUNDLE_STAGING_REFUSED {error:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn bundle_usage() -> ExitCode {
    eprintln!("usage: horizon-package-check --bundle-staging SEQUENCE BASE_KEY BASE_MANIFEST BASE_SIGNATURE SSDB_ELF AUTH_ELF SENTINEL_KEY COMPANION_MANIFEST COMPANION_SIGNATURE COMPANION_ELF");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
fn scope_arguments(
    args: &[std::ffi::OsString],
) -> Option<horizon_central::deployment::NativeProvisioning<'_>> {
    use horizon_central::deployment::{NativeCatalogueLayout, NativeProvisioning};
    use horizon_core::catalogue::Name;
    use std::path::Path;
    let [ssdb, auth, auth_connection, catalogue_connection, tenant, layout] = args else {
        return None;
    };
    let tenant = Name::parse(tenant.to_str()?).ok()?;
    let layout = match layout.to_str()? {
        "classic" => NativeCatalogueLayout::Classic,
        "membership" => NativeCatalogueLayout::Membership,
        _ => return None,
    };
    Some(NativeProvisioning {
        ssdb: Path::new(ssdb),
        auth: Path::new(auth),
        auth_enrollment: Path::new(auth_connection),
        catalogue_enrollment: Path::new(catalogue_connection),
        tenant,
        layout,
    })
}

#[cfg(target_os = "linux")]
fn native_scope(args: &[std::ffi::OsString]) -> ExitCode {
    let Some(scope) = scope_arguments(args) else {
        eprintln!("usage: horizon-package-check --native-scope-only SSDB_DIR AUTH_DIR AUTH_CONNECTION CATALOGUE_CONNECTION TENANT classic|membership");
        return ExitCode::from(2);
    };
    match scope.check() {
        Ok(()) => {
            println!("NATIVE_SCOPE_SHAPE_ONLY; NO PACKAGE, STARTUP OR ROW TEST");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("NATIVE_SCOPE_REFUSED; check private state and distinct native enrollments");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn installed_native(args: &[std::ffi::OsString]) -> ExitCode {
    let usage = || {
        eprintln!("usage: horizon-package-check --installed-native-check SEQUENCE KEY MANIFEST SIGNATURE SSDB_ELF AUTH_ELF SSDB_DIR AUTH_DIR AUTH_CONNECTION CATALOGUE_CONNECTION TENANT classic|membership");
        ExitCode::from(2)
    };
    let Some((pkg, scope)) = args.split_at_checked(6) else {
        return usage();
    };
    let (Some((key, sequence, paths)), Some(scope)) = (arguments(pkg), scope_arguments(scope))
    else {
        return usage();
    };
    match horizon_central::deployment::installed_native_preflight(paths, &key, sequence, scope) {
        Ok(digest) => {
            print!("INSTALLED_PREFLIGHT_ONLY sequence={sequence} manifest_sha256=");
            print_digest(digest);
            println!("; NO STARTUP OR ROW TEST");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("INSTALLED_PREFLIGHT_REFUSED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn operator_plan(args: &[std::ffi::OsString]) -> ExitCode {
    let [file] = args else {
        eprintln!("usage: horizon-package-check --operator-plan-check PLAN");
        return ExitCode::from(2);
    };
    use horizon_central::operator_plan::TrustedOperatorPlan;
    match TrustedOperatorPlan::open(std::path::Path::new(file)).and_then(|plan| plan.preflight()) {
        Ok((seq, digest)) => {
            print!("OPERATOR_PLAN_PREFLIGHT_ONLY sequence={seq} manifest_sha256=");
            print_digest(digest);
            println!("; NO STARTUP OR ROW TEST");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("OPERATOR_PLAN_REFUSED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn commissioning_config(args: &[std::ffi::OsString]) -> ExitCode {
    use horizon_central::operator_plan::TrustedOperatorPlan;
    use std::path::Path;
    let [plan, auth, catalogue] = args else {
        eprintln!("usage: horizon-package-check --commissioning-config-check PLAN AUTH_PROFILE CATALOGUE_EXPECTATION");
        return ExitCode::from(2);
    };
    let result = TrustedOperatorPlan::open(Path::new(plan))
        .and_then(|plan| plan.prepare_commissioning(Path::new(auth), Path::new(catalogue)))
        .and_then(|prepared| prepared.preflight());
    match result {
        Ok((seq, digest)) => {
            print!("COMMISSIONING_CONFIG_PREFLIGHT_ONLY sequence={seq} manifest_sha256=");
            print_digest(digest);
            println!("; NO STARTUP, LIVE PROBE OR ROW TEST");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("COMMISSIONING_CONFIG_REFUSED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn application_submission_config(args: &[std::ffi::OsString]) -> ExitCode {
    use horizon_central::operator_plan::TrustedOperatorPlan;
    use std::path::Path;
    let [plan, auth, submission] = args else {
        eprintln!("usage: horizon-package-check --application-submission-check PLAN AUTH_PROFILE SUBMISSION_PROFILE");
        return ExitCode::from(2);
    };
    match TrustedOperatorPlan::open(Path::new(plan))
        .and_then(|plan| plan.application_submission(Path::new(auth), Path::new(submission)))
    {
        Ok(_) => {
            println!("APP_SUBMISSION_CONFIG_BOUND; NO STARTUP, LIVE PROBE OR ROW TEST");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("APP_SUBMISSION_CONFIG_REFUSED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn catalogue_backup(args: &[std::ffi::OsString], require_identity: bool, json: bool) -> ExitCode {
    use horizon_central::{
        backup_preflight::CatalogueBackupBinding, operator_plan::TrustedOperatorPlan,
    };
    use std::path::Path;
    let [plan, expected] = args else {
        eprintln!(
            "usage: horizon-package-check --catalogue-backup-check[-identity[-json]] PLAN BACKUP_PIN"
        );
        return ExitCode::from(2);
    };
    match TrustedOperatorPlan::open(Path::new(plan)).and_then(|plan| {
        if require_identity {
            plan.identity_bound_backup_preflight(Path::new(expected))
        } else {
            plan.backup_preflight(Path::new(expected))
        }
    }) {
        Ok(verified) => {
            if json {
                print!("{}", verified.json_line());
                return ExitCode::SUCCESS;
            }
            let pin = verified.pin();
            print!(
                "CATALOGUE_BACKUP_PREFLIGHT_ONLY bytes={} sha256=",
                pin.bytes
            );
            print_digest(pin.sha256);
            if matches!(
                verified.binding(),
                CatalogueBackupBinding::NativeStorageIdentity { .. }
            ) {
                print!(" binding=storage_identity");
            }
            println!("; NO RESTORE, STARTUP OR ROW TEST");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("CATALOGUE_BACKUP_REFUSED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(14).collect();
    if args
        .first()
        .is_some_and(|arg| arg == "--catalogue-backup-check")
    {
        return catalogue_backup(&args[1..], false, false);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--catalogue-backup-check-identity")
    {
        return catalogue_backup(&args[1..], true, false);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--catalogue-backup-check-identity-json")
    {
        return catalogue_backup(&args[1..], true, true);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--application-submission-check")
    {
        return application_submission_config(&args[1..]);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--commissioning-config-check")
    {
        return commissioning_config(&args[1..]);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--operator-plan-check")
    {
        return operator_plan(&args[1..]);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--installed-native-check")
    {
        return installed_native(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "--native-scope-only") {
        return native_scope(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "--bundle-staging") {
        return bundle(&args[1..]);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--sandbox-preparation-check")
    {
        return inspect_preparation(&args[1..], false);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--sandbox-preparation-check-json")
    {
        return inspect_preparation(&args[1..], true);
    }
    let staging = args.first().is_some_and(|arg| arg == "--staging");
    let Some((key, sequence, paths)) = arguments(&args[usize::from(staging)..]) else {
        eprintln!("usage: horizon-package-check SEQUENCE INDEPENDENT_KEY_HEX MANIFEST SIGNATURE SSDB_ELF AUTH_ELF");
        return ExitCode::from(2);
    };
    if staging {
        return match paths.check_staging(&key, sequence) {
            Ok(digest) => {
                print!("SIGNED_STAGING_ONLY sequence={sequence} manifest_sha256=");
                for byte in digest {
                    print!("{byte:02x}");
                }
                println!("; NO INSTALL OR STARTUP");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("STAGING_REFUSED {error:?}");
                ExitCode::FAILURE
            }
        };
    }
    match paths.preflight(&key, sequence) {
        Ok(release) => {
            print!(
                "PACKAGE_BYTES_VERIFIED sequence={} manifest_sha256=",
                release.sequence()
            );
            for byte in release.manifest_digest() {
                print!("{byte:02x}");
            }
            println!("; NO STARTUP OR DEPLOYMENT");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("PACKAGE_REFUSED {error:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("horizon-package-check requires Linux");
    ExitCode::from(2)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn operator_pin_is_exact_and_rejects_extra_arguments() {
        let key = "ab".repeat(32);
        let args = |seq: &str, key: &str| {
            [seq, key, "manifest", "signature", "ssdb", "auth"].map(std::ffi::OsString::from)
        };
        let valid = args("42", &key);
        let (pubkey, sequence, paths) = arguments(&valid).unwrap();
        assert_eq!((pubkey, sequence), ([0xab; 32], 42));
        assert_eq!(paths.ssdb_binary, std::path::Path::new("ssdb"));
        for seq in ["", "0", "042", "+42", " 42", "18446744073709551616"] {
            assert!(arguments(&args(seq, &key)).is_none());
        }
        for malformed in [&key[..63], &"AB".repeat(32), &"00".repeat(32)] {
            assert!(arguments(&args("42", malformed)).is_none());
        }
        let too_many = [valid.as_slice(), &["extra".into()]].concat();
        assert!(arguments(&too_many).is_none());
    }
}
