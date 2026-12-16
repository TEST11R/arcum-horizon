//! Manual disposable lab entry point, not installed by the product.
use horizon_central::{
    collector_package::{CollectorPackage, CollectorPaths},
    components::NativeLabPaths,
    release::{VerifiedRelease, MANIFEST_LEN},
};
use horizon_core::catalogue::{Name, ZoneKey};
use horizon_sentinel::qualification::Lab;
use horizon_store::evidence::Binding;
use std::{fs::File, io::Read, num::NonZeroU64, path::Path, process::ExitCode};

const ACK: &str = "--write-disposable-ledger";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(stage) => {
            eprintln!("HZ-COLLECTOR-LAB-STOP: {stage}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let [ack, base, base_sig, base_key, base_seq, companion, companion_sig, elf, companion_key, state, deployment, enrollment, tenant, zone, tenant_id, node_id, node_key, key_epoch, row1, row2] =
        args
    else {
        return Err("expected --write-disposable-ledger BASE BASE_SIG BASE_KEY BASE_SEQUENCE COMPANION COMPANION_SIG COLLECTOR_ELF COMPANION_KEY COLLECTOR_STATE SSDB_DEPLOYMENT SSDB_ENROLLMENT TENANT ZONE SENTINEL_TENANT_ID NODE_ID NODE_PUBLIC_KEY KEY_GENERATION ROW1 ROW2".into());
    };
    if ack != ACK {
        return Err("missing explicit disposable-ledger consent; no work performed".into());
    }
    let binding = Binding {
        zone: ZoneKey {
            tenant: Name::parse(tenant).map_err(|_| "invalid tenant")?,
            zone: Name::parse(zone).map_err(|_| "invalid zone")?,
        },
        sentinel_tenant: hex(tenant_id)?,
        node: hex(node_id)?,
        verifying_key: hex(node_key)?,
        generation: number(key_epoch)?.get(),
    };
    let receipt_rows = [number(row1)?, number(row2)?];
    if receipt_rows[0] == receipt_rows[1] {
        return Err("receipt rows must differ".into());
    }
    let base = VerifiedRelease::verify(
        &record::<MANIFEST_LEN>(Path::new(base))?,
        &record::<64>(Path::new(base_sig))?,
        &hex(base_key)?,
        number(base_seq)?.get(),
    )
    .map_err(|_| "signed Central base admission failed")?;
    let mut collector = CollectorPackage::open(
        &base,
        CollectorPaths {
            manifest: Path::new(companion),
            signature: Path::new(companion_sig),
            binary: Path::new(elf),
        },
        &hex(companion_key)?,
    )
    .map_err(|_| "signed collector companion admission failed")?;
    let paths = NativeLabPaths::open(
        Path::new(deployment),
        Path::new(enrollment),
        Path::new(state),
    )
    .map_err(|_| "invalid disposable SSDB or collector state boundary")?;
    let evidence = Lab {
        binding: &binding,
        paths: &paths,
        receipt_rows,
    }
    .run(&mut collector)
    .map_err(|err| {
        format!("native lab step failed: {err:?}; inspect native state, do not retry")
    })?;
    println!(
        "HZ-COLLECTOR-LAB-PASS sequence={} generation={} reopened_sequence={} reopened_generation={} wrong_scope=denied",
        evidence.first.sequence(),
        evidence.first.generation(),
        evidence.reopened.sequence(),
        evidence.reopened.generation()
    );
    Ok(())
}

fn hex<const N: usize>(value: &str) -> Result<[u8; N], String> {
    if value.len() != N * 2 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex public pin or identity".into());
    }
    let mut out = [0; N];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| "invalid hex byte")?;
    }
    Ok(out)
}

fn number(value: &str) -> Result<NonZeroU64, String> {
    value.parse().map_err(|_| "expected nonzero integer".into())
}

fn record<const N: usize>(path: &Path) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    let mut file = File::open(path).map_err(|_| "unavailable base release record")?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() == N as u64)
    {
        return Err("wrong base release record type or size".into());
    }
    file.read_exact(&mut bytes)
        .map_err(|_| "short base release record")?;
    let mut extra = [0; 1];
    if file
        .read(&mut extra)
        .map_err(|_| "unreadable record tail")?
        != 0
    {
        return Err("oversized base release record".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_an_explicit_lab_run_before_opening_files() {
        assert!(run(&[]).unwrap_err().contains(ACK));
        assert!(run(&vec![String::from("invalid"); 20])
            .unwrap_err()
            .contains("no work performed"));
    }

    #[test]
    fn documented_positional_command_requires_deployment_and_distinct_rows() {
        let absent = "/dev/null/hz-fixture";
        let mut args: Vec<String> = [
            ACK,
            absent,
            absent,
            &"11".repeat(32),
            "7",
            absent,
            absent,
            absent,
            &"22".repeat(32),
            absent,
            absent,
            absent,
            "owner",
            "EU1",
            &"33".repeat(16),
            &"44".repeat(16),
            &"55".repeat(32),
            "1",
            "9",
            "9",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(run(&args).unwrap_err(), "receipt rows must differ");
        args[19] = "10".into();
        assert_eq!(run(&args).unwrap_err(), "unavailable base release record");
        args.remove(10); // SSDB_DEPLOYMENT is not inferred from the enrollment.
        assert!(run(&args).unwrap_err().contains(ACK));
    }

    #[test]
    fn parses_only_exact_public_pins_and_positive_rows() {
        assert_eq!(hex::<2>("aB00").unwrap(), [0xab, 0]);
        assert!(hex::<2>("é00").is_err());
        assert!(hex::<2>("ffffaa").is_err());
        assert!(number("0").is_err());
    }
}
