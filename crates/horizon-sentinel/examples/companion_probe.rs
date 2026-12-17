//! Offline synthetic-key probe for the actual one-shot companion.
#[cfg(target_os = "linux")]
fn main() {
    use ed25519_dalek::SigningKey;
    use horizon_core::catalogue::{Name, ZoneKey};
    use horizon_sentinel::{collector::SampleRequest, collector_io, Placement, Verifier};
    use sentinel_core::{Enrollment, NodeId, TenantId};
    use std::{
        fs,
        io::Write,
        num::NonZeroU64,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        process::{Command, Stdio},
        time::{SystemTime, UNIX_EPOCH},
    };
    let binary = std::env::args_os()
        .nth(1)
        .expect("actual built collector path");
    let micros = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros()
    };
    let root = std::env::temp_dir().join(format!(
        "hz-companion-proof-{}-{}",
        std::process::id(),
        micros()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = Temp(root);
    let key_path = root.0.join("collector.identity");
    let tenant = TenantId([3; 16]);
    let node = NodeId([4; 16]);
    let seed = [8; 32]; // deliberately synthetic and not production custody
    let mut record = b"HZSCID01".to_vec();
    record.extend(tenant.0);
    record.extend(seed);
    record.splice(8..8, node.0);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
        .unwrap()
        .write_all(&record)
        .unwrap();
    let valid = SampleRequest {
        node,
        tenant,
        sequence: NonZeroU64::MIN,
    };
    let run = |request: SampleRequest, trailing: bool| {
        let mut child = Command::new(&binary)
            .current_dir(&root.0)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut wire = Vec::new();
        collector_io::write_request(request, &mut wire).unwrap();
        if trailing {
            wire.push(0);
        }
        child.stdin.take().unwrap().write_all(&wire).unwrap();
        child.wait_with_output().unwrap()
    };
    let observed = run(valid, false);
    assert!(observed.status.success(), "{:?}", observed.status);
    let signed = valid.decode_response(&observed.stdout).unwrap();
    let zone = ZoneKey {
        tenant: Name::parse("owner").unwrap(),
        zone: Name::parse("EU1").unwrap(),
    };
    let public_key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let mut verifier = Verifier::new(
        &zone.tenant,
        tenant,
        vec![Placement {
            zone: zone.clone(),
            enrollment: Enrollment {
                node,
                tenant,
                public_key,
                generation: 1,
                revoked: false,
            },
        }],
        5000,
    )
    .unwrap();
    let time = u64::try_from(micros() / 1000).unwrap();
    assert!(verifier
        .observe(
            &zone,
            signed.header(),
            signed.payload(),
            signed.signature(),
            time
        )
        .is_ok());
    let other = SampleRequest {
        tenant: TenantId([9; 16]),
        ..valid
    };
    for bad in [run(other, false), run(valid, true)] {
        assert!(!bad.status.success());
        assert!(bad.stdout.is_empty());
    }
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let bad = run(valid, false);
    assert!(!bad.status.success() && bad.stdout.is_empty());
    println!(
        "HZ-COLLECTOR-COMPANION-PASS: exact signed memory observation and three silent refusals"
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
