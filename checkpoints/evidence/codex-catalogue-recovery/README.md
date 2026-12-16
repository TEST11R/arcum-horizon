# Codex catalogue recovery evidence

Branch `codex/catalogue-recovery-proof` from `502311378823d923e842c86f77880b3c94ffead3`.
Implementation `4e276f5f6405fa2e882593857072294cae262e5a`.
GRID `c79369139058319d808599322df94fa7bd1aa439`, tree
`84ec763a99ef866de34db52ce8647a4ffb5c6c7e`. Local debug CLI SHA-256
`295ab98d15c7f6d67db4e115381b3d3d2a192422c3c2c636934634933a6e3033`.
Rust 1.100.1, sandbox only. Local build digest establishes fixture identity only.

## Commands

Run from /workspace/arcum-horizon unless indicated. Each command below
exited 0. The initial /workspace git status -sb exited 128 before cloning.
The initial which cargo exited 1. Rust was installed under /workspace only.

```bash
git fetch origin dev/hz-002-native-catalogue
git switch -c codex/catalogue-recovery-proof FETCH_HEAD
git clone -q https://github.com/TEST11R/ssdb-grid.git ../grid
git -C ../grid checkout -q c79369139058319d808599322df94fa7bd1aa439
export CARGO_HOME=/workspace/cargo RUSTUP_HOME=/workspace/rustup PATH=/workspace/cargo/bin:$PATH SSDB_SOURCE=/workspace/grid CARGO_TARGET_DIR=/workspace/target
curl -fsSL https://sh.rustup.rs -o ../rust.sh
sh ../rust.sh -y --no-modify-path --profile minimal --component clippy,rustfmt
(cd ../grid && cargo build -p ssdb-reception --bin ssdb --locked >../build.log 2>&1)
(cd ../grid && cargo fetch --locked >../fetch.log 2>&1)
export SSDB_BIN=/workspace/target/debug/ssdb SSDB_PACKAGE_SHA256=$(sha256sum /workspace/target/debug/ssdb | cut -d" " -f1)
sh scripts/test-ssdb-catalogue.sh --schema-only >../base.log 2>&1
HZ_EXACT_SCHEMA=1 sh scripts/test-ssdb-catalogue.sh --schema-only >../exact.log 2>&1
HZ_EXACT_SCHEMA=1 sh scripts/test-ssdb-catalogue.sh --schema-only >../recovery.log 2>&1
(cd ../grid && cargo test --locked --offline -p ssdb-storage --test schema_migration >../native.log 2>&1)
HZ_EXACT_SCHEMA=1 sh scripts/test-ssdb-catalogue.sh --schema-only >../audit.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../rows.log 2>&1
sh scripts/build-local.sh >../core.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../populated.log 2>&1
rustfmt --edition 2021 --check crates/horizon-store/src/migration_{audit,evidence}.rs
rustfmt --edition 2024 --check scripts/fixtures/catalogue_schema.rs
sh -n scripts/test-ssdb-catalogue.sh
git diff --check
sh scripts/test-libssdb-inputs.sh >../inputs.log 2>&1
HZ_EXACT_SCHEMA=1 sh scripts/test-ssdb-catalogue.sh --schema-only >../final-schema.log 2>&1
git diff --cached --check
```

## Sandbox results

Base, exact, recovery, audit and rows were incremental runs.
Final-schema and populated each passed 58 Horizon tests and strict Clippy.
GRID checked ordered types, nullability and uniqueness for both layouts
and restored copies, including the same-width integer control. Stale,
foreign and damaged archives failed integrity checks and could not reconnect.
The populated run also verified stale CAS denial, 16+1 synthetic rows,
partial sealed restore under a new epoch, exact values and versions, and
index checks. The original was reopened between batches. The copy remained
read-only after reconnect. Native schema migration passed forward and rollback
in one test, two syscall-fault cases ignored. Core passed 27 + 10 tests.
Pinned client staging passed. [Log hashes](sha256.txt).

## Continuation prompt

Keep Dot's branch and checkpoint numbering separate. Recheck both heads.
Use the pinned client in a separately authorized socket-capable sandbox
to qualify the real application-row audit with receipts and tombstones,
exclusive writer interruption, partial backfill denial, lost reply
reconciliation and service restart. Never retry an unknown write.
The engine test uses synthetic data and orderly transaction reopen.
No client row I/O, process crash, live Auth or Sentinel integration,
cutover, deployment or formal gate closure was demonstrated. Score 0/11.

## Cross-process interruption and uncertain outcomes

Parent `10d6f039b84e9c019050120027acf71a5cc5e96e`.
Implementation `8c68edc1f15044fab0207f76de8ae1cc91ba627f`.
Same GRID, CLI, toolchain and environment as above. Commands below each exited 0.

```bash
git fetch origin dev/hz-002-native-catalogue codex/catalogue-recovery-proof
sh scripts/test-ssdb-catalogue.sh --compile-only >../guard.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../exit.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../exit-final.log 2>&1
git diff --check
sh -n scripts/test-ssdb-catalogue.sh
rustfmt --edition 2021 --check crates/horizon-store/src/migration_audit.rs
rustfmt --edition 2024 --check scripts/fixtures/catalogue_schema.rs
git diff --cached --check
```

Final run passed 60 Horizon tests, strict Clippy and three GRID tests.
The two intentional contender exits (71) confirmed Busy. The two writer
exits (72) skipped destructors before or after commit on separate Racks.
Reopen found both NULLs or both committed markers respectively, with
matching values, versions and valid indexes. No mutation was replayed.
The Horizon guard was exercised with injected results. This does not
simulate transport delivery or a crash during the commit syscall.

### Continuation prompt

Keep this work on the Codex branch. Check remote heads and retain the
pinned tools. Exercise the actual signed client in an authorized lab
when available, including receipt families, lost responses, and service
restart. Never bypass socket restrictions or enable cutover. No deployment.
No formal acceptance change (0/11).
