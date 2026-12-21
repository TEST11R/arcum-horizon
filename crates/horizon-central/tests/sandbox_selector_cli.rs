#![cfg(target_os = "linux")]

use horizon_central::release::unsigned_manifest;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(action: &str, root: &Path, signer: &str, tail: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-release-sandbox"))
        .arg(action)
        .arg(root)
        .arg(signer)
        .args(tail)
        .env_clear()
        .output()
        .unwrap()
}

fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    String::from_utf8(out.stdout).unwrap()
}

fn refused(out: Output) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"SANDBOX_RELEASE_REFUSED\n");
}

#[test]
fn exact_signed_inert_slots_survive_cli_upgrade_and_rollback() {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("hz-selector-cli-{}-{ns}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let fixture = Fixture(root);
    let root = &fixture.0;
    let key = Ed25519KeyPair::from_seed_unchecked(&[37; 32]).unwrap();
    let signer = hex(key.public_key().as_ref());
    let place = |sequence: u64, suffix: u8| {
        let source = root.join(format!("source-{sequence}"));
        fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
        let ssdb = [0x7f, b'E', b'L', b'F', suffix];
        let auth = [0x7f, b'E', b'L', b'F', suffix + 1];
        let manifest = unsigned_manifest(
            sequence,
            Sha256::digest(ssdb).into(),
            Sha256::digest(auth).into(),
        )
        .unwrap();
        let signature = key.sign(&manifest);
        let digest = hex(&Sha256::digest(manifest));
        let paths = ["manifest", "sig", "ssdb", "auth"].map(|name| source.join(name));
        for (i, (path, data)) in paths
            .iter()
            .zip([manifest.as_slice(), signature.as_ref(), &ssdb, &auth])
            .enumerate()
        {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(if i >= 2 { 0o700 } else { 0o600 })
                .open(path)
                .unwrap()
                .write_all(data)
                .unwrap();
        }
        let seq = sequence.to_string();
        let status = success(cli(
            "stage",
            root,
            &signer,
            &[
                &seq,
                &digest,
                paths[0].to_str().unwrap(),
                paths[1].to_str().unwrap(),
                paths[2].to_str().unwrap(),
                paths[3].to_str().unwrap(),
            ],
        ));
        assert!(status.ends_with("; NOT SELECTED\n"));
        let stage = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("base-")
            })
            .unwrap();
        assert!(success(cli(
            "place",
            root,
            &signer,
            &[&seq, &digest, stage.to_str().unwrap()]
        ))
        .contains(&digest));
        fs::remove_dir_all(stage).unwrap();
        digest
    };
    let first = place(7, 1);
    let next = place(8, 3);
    assert!(success(cli("initialize", root, &signer, &["7", &first])).contains("generation=1"));
    let selected = root.join("sandbox-selection.record");
    let before = fs::read(&selected).unwrap();
    refused(cli("inspect", root, &"11".repeat(32), &[]));
    refused(cli("select", root, &signer, &["8", &next, "2"]));
    assert_eq!(fs::read(&selected).unwrap(), before);
    refused(cli("preview-select", root, &signer, &["8", &next, "2"]));
    let preview = success(cli("preview-select", root, &signer, &["8", &next, "1"]));
    assert_eq!(
        preview,
        "SANDBOX_SELECTION_PREVIEW next_generation=2; NO WRITE OR DEPLOYMENT\n"
    );
    assert_eq!(fs::read(&selected).unwrap(), before);
    assert!(success(cli("select", root, &signer, &["8", &next, "1"])).contains("generation=2"));
    assert!(success(cli("inspect", root, &signer, &[]))
        .contains(&format!("manifest={next} generation=2")));
    let upgraded = fs::read(&selected).unwrap();
    refused(cli(
        "preview-rollback",
        root,
        &signer,
        &["7", &first, "2", &first, "7"],
    ));
    refused(cli(
        "preview-rollback",
        root,
        &signer,
        &["7", &first, "2", &next, "8"],
    ));
    assert_eq!(
        success(cli(
            "preview-rollback",
            root,
            &signer,
            &["7", &first, "2", &next, "7"]
        )),
        "SANDBOX_SELECTION_PREVIEW next_generation=3; NO WRITE OR DEPLOYMENT\n"
    );
    assert_eq!(fs::read(&selected).unwrap(), upgraded);
    assert!(success(cli(
        "rollback",
        root,
        &signer,
        &["7", &first, "2", &next, "7"]
    ))
    .contains("generation=3"));
    assert!(success(cli("inspect", root, &signer, &[]))
        .contains(&format!("manifest={first} generation=3")));
    let rolled_back = fs::read(&selected).unwrap();
    assert!(
        success(cli("inspect-exact", root, &signer, &["7", &first, "3"]))
            .contains(&format!("manifest={first} generation=3"))
    );
    for (pin, sequence, digest, generation) in [
        (signer.as_str(), "7", first.as_str(), "1"),
        (signer.as_str(), "8", next.as_str(), "3"),
        (&"11".repeat(32), "7", first.as_str(), "3"),
    ] {
        let out = cli("inspect-exact", root, pin, &[sequence, digest, generation]);
        assert_eq!(out.status.code(), Some(4));
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            b"SANDBOX_SELECTION_INDETERMINATE; exact expected selection not verified\n"
        );
        assert_eq!(fs::read(&selected).unwrap(), rolled_back);
    }

    assert!(success(cli(
        "inspect-exact",
        root,
        &signer,
        &["7", &first, "3", "8"]
    ))
    .contains(&format!("manifest={first} generation=3")));
    let floor_mismatch = cli("inspect-exact", root, &signer, &["7", &first, "3", "7"]);
    assert_eq!(floor_mismatch.status.code(), Some(4));
    assert!(floor_mismatch.stdout.is_empty());
    assert_eq!(fs::read(&selected).unwrap(), rolled_back);
    refused(cli("sync-exact", root, &signer, &["7", &first, "3", "7"]));
    refused(cli("sync-exact", root, &signer, &["8", &next, "3", "8"]));
    assert_eq!(
        success(cli("sync-exact", root, &signer, &["7", &first, "3", "8"])),
        "SANDBOX_SELECTOR_SYNC_ACKNOWLEDGED generation=3; COLD DURABILITY NOT TESTED\n"
    );
    assert_eq!(fs::read(&selected).unwrap(), rolled_back);
    // A previously selected sequence stays below the independent high-water
    // rule after rollback, even with the correct current selector generation.
    refused(cli("select", root, &signer, &["8", &next, "3"]));
    assert_eq!(fs::read(&selected).unwrap(), rolled_back);
    refused(cli("preview-select", root, &signer, &["8", &next, "3"]));
    assert_eq!(fs::read(&selected).unwrap(), rolled_back);
    let later = place(9, 5);
    assert!(success(cli("select", root, &signer, &["9", &later, "3"])).contains("generation=4"));
    assert!(success(cli("inspect", root, &signer, &[]))
        .contains(&format!("manifest={later} generation=4")));
    assert!(!root.join("current").exists());
}
