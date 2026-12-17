# Central project continuation

Codex branch `codex/catalogue-recovery-proof`. Parent
`1d0ad8caf66d2ae13806b24aa113e021190f0df1`. Canonical HZ-108
`39fd8b68d70ba2cd383814cafea9cc24ab250fa8` integrated at
`8619fe1c23fbda0c289ae3dbe2f9f82c18863e8b`. H01 inventory
`8a34bdff3b9ab30efdeb8af972f592e3a62237c5`. H07 policy
`0b4bf29872775a0df2cc5bdac1024ade74398704`. Subsequent canonical
HZ-110 input `16e16ad9ff0706c074915376f065c7f34eeac548`.

Same [pinned CLI and Rust environment](../codex-catalogue-recovery/README.md).
From repository root, each command exited 0.

```bash
git fetch origin dev/hz-002-native-catalogue codex/catalogue-recovery-proof
git merge --no-commit --no-ff 39fd8b68d70ba2cd383814cafea9cc24ab250fa8
sh scripts/test-central-read.sh --offline-only >../sync108.log 2>&1
python3 scripts/fixtures/v37_inventory.py --print > docs/v37-inventory.tsv
python3 scripts/fixtures/v37_inventory.py
sha256sum arcum-horizon-v37-source.zip docs/v37-inventory.tsv ../sync108.log
git hash-object arcum-horizon-v37-source.zip
sh scripts/build-local.sh >../workforce.log 2>&1
cargo clippy --workspace --locked --offline --all-targets -- -D warnings >../workforce-clippy.log 2>&1
sh scripts/build-local.sh >../workforce-final.log 2>&1
cargo clippy --workspace --locked --offline --all-targets -- -D warnings >../workforce-clippy-final.log 2>&1
rustfmt --edition 2021 --check crates/horizon-core/src/workforce.rs
sh scripts/test-central-read.sh --offline-only >../central108.log 2>&1
git fetch origin dev/hz-002-native-catalogue
git merge --no-commit --no-ff 16e16ad9ff0706c074915376f065c7f34eeac548
sh scripts/test-central-read.sh --offline-only >../central110.log 2>&1
git diff --cached --check
```

H01 verified the original archive, all 198 members and two tamper denials.
See [review limitations](../../../docs/V37-SOURCE-INVENTORY.md). H07 core
passed 29 + 10 tests including all rank combinations. No worker assignment
or execution was attempted. No listener, deployment or acceptance change.

## Continuation prompt

Continue H01 through H11 on this isolated branch. Recheck remote heads,
keep Dot's lifecycle work separate, and preserve the existing migration
safeguards. Connect H07 eligibility to scoped, verified worker package
and owner evidence. Keep research disabled and do not grant execution.
All 11 formal gates remain open.

## H07 signed worker evidence and private approval registry

Parent `c3dd8db38cf4217a03f57b32e2cb1a57f6f01a28`, implementation
`a8515f95d6b4ebaa8969106377ac265601e78387`. HZ-110 unchanged. Same
sandbox, toolchain, SSDB pin and CLI as earlier. Commands in Bash from
the repository root, exit 0 unless marked. Intermediate worker-only runs
preceded the official client dependency and final combined checks.

```bash
git fetch origin dev/hz-002-native-catalogue codex/catalogue-recovery-proof
git clone -q https://github.com/TEST11R/mini-horizon.git ../mini # 128 HTTP 503
git clone -q --no-checkout https://github.com/TEST11R/mini-horizon.git ../mini
git -C ../mini checkout -q 2366bee760597e47dd683b11d387522b5d18d7a5
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.file:///workspace/mini.insteadOf GIT_CONFIG_VALUE_0=https://github.com/TEST11R/mini-horizon CARGO_NET_GIT_FETCH_WITH_CLI=true cargo build --manifest-path crates/horizon-workforce/Cargo.toml >../worker-build.log 2>&1
(cd crates/horizon-workforce && cargo test --locked --offline >../../../worker-tests.log 2>&1) # 101 redundant Clone/Copy derivation on non-Copy denial
(cd crates/horizon-workforce && cargo test --locked --offline >../../../worker-tests2.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../worker-lint.log 2>&1)
cargo tree --offline --manifest-path crates/horizon-workforce/Cargo.toml >../worker-tree.log 2>&1
sh scripts/test-ssdb-catalogue.sh --compile-only >../fence.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../worker-recovery.log 2>&1
(cd crates/horizon-workforce && cargo test --locked --offline >../../../worker-combined.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../worker-combined-lint.log 2>&1)
(cd crates/horizon-workforce && cargo test --locked --offline >../../../worker-final.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../worker-final-lint.log 2>&1 && cargo fmt --check)
sh scripts/test-central-read.sh --offline-only >../central-worker.log 2>&1
rustfmt --edition 2021 --check crates/horizon-store/src/worker_approval.rs scripts/fixtures/ssdb_catalogue.rs
rustfmt --edition 2024 --check scripts/fixtures/catalogue_schema.rs
sh -n scripts/test-ssdb-catalogue.sh
git diff --cached --check
```

Six workforce tests passed with synthetic bytes, ephemeral Mini ML-DSA-65
signatures, independent test owner signatures and injected approval read
results. The locked combined graph passed with zeroize 1.8.2 after the
preliminary standalone build selected 1.9.2. See the [architecture
notes](../../../docs/ARCHITECTURE.md#signed-worker-preview-and-native-approval-revision).
The catalogue lane passed 63 Rust tests plus four GRID tests including
physical approval schema, unique identity, revocation, stale CAS denial
and reopen. The official client checked private enrollment and pre-I/O
denials. Central passed 86 library cases, one CLI and the separately run
Auth descriptor case. Signed package pair and standalone Sentinel CLI
fixtures remain unrun. No actual client row exchange or worker execution.

### Continuation prompt

Check both heads. Continue project work H01–H11, including H07 exact
Auth binding and atomic assignment, idempotent revocation and receipts
under concurrent capacity limits. Preserve the Mini destination boundary,
keep unknown writes unreplayed and use the pinned native tools. Live
client reconciliation, custody and isolation remain unqualified. No
deployment or formal acceptance (0/11).

## H03 and H07 authenticated accounting

Parent `eb36619d4adde6d2b71d6d6a1efd9e600abac4f7`. Implementation
`8d8f46c2224d4c70f5b3d15cb4d57f4000c0273c`. Same pinned environment.
Commands below exited 0 unless marked. Run from repository root in Bash.

```bash
git fetch origin dev/hz-002-native-catalogue codex/catalogue-recovery-proof
cargo test --locked --offline --manifest-path crates/horizon-auth/Cargo.toml --lib >../wauth.log 2>&1
cargo tree --offline --manifest-path crates/horizon-workforce/Cargo.toml >../wauth-tree.log 2>&1
(cd crates/horizon-workforce && cargo test --locked --offline >../../../wauth-work.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../wauth-lint.log 2>&1)
sh scripts/test-ssdb-catalogue.sh --compile-only >../assignment-build.log 2>&1
(cd crates/horizon-workforce && cargo test --locked --offline >../../../acct.log 2>&1) # 101 extracted verifier lacked authority argument
(cd crates/horizon-workforce && cargo test --locked --offline >../../../acct2.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../acct-lint.log 2>&1)
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../acct-native.log 2>&1
cargo clippy --manifest-path crates/horizon-auth/Cargo.toml --locked --offline --all-targets -- -D warnings >../wauth-clippy.log 2>&1
sh scripts/test-central-read.sh --offline-only >../acct-central.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../acct-native-final.log 2>&1
cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline >../acct-final.log 2>&1
cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings >../acct-final-lint.log 2>&1
sh scripts/test-central-read.sh --offline-only >../acct-central-final.log 2>&1
cargo fmt --check --manifest-path crates/horizon-workforce/Cargo.toml
rustfmt --edition 2021 --check crates/horizon-auth/src/lib.rs crates/horizon-store/src/worker_approval.rs scripts/fixtures/ssdb_catalogue.rs
rustfmt --edition 2024 --check scripts/fixtures/catalogue_schema.rs
sh -n scripts/test-central-read.sh
sh -n scripts/test-ssdb-catalogue.sh
git diff --cached --check
```

Auth passed eight library tests. Workforce passed nine. Catalogue passed
67 plus four GRID tests. Central passed 86 library tests, one CLI and one
separate descriptor test. The signed package pair and standalone Sentinel
fixtures remain unrun. No TLS listener or native service was started.
See [the accounting contract](../../../docs/ARCHITECTURE.md#authenticated-workforce-accounting).

The storage fixture used actual GRID transactions against disposable rows
and discarded a stale transaction without committing. Native client
pre-I/O refusal, Rust policy tests and storage behavior were tested
separately. They do not prove that live signed exchanges, authorization,
concurrency or process recovery work together.

### Continuation prompt

Continue Central H01–H11 on the Codex branch. Check both heads. Next
address independent workforce identity, current heartbeat evidence and
isolation requirements with the pinned Mini contracts. Keep execution
disabled and preserve the unknown-write rule. No deployment or acceptance
change (0/11).

## H03 H07 H08 worker enrollment and heartbeat

Parent `2a07050358812a9c4095290e55a1b78e8c6414bc`. Implementation
`ce98c948c1b6fbd0261d63aa63fe000c4052947d`. Same environment and
SSDB pin as above. Added Mini `mh-workload` from the existing immutable
`2366bee760597e47dd683b11d387522b5d18d7a5` checkout. Reviewed the original
archive's runtime.py signed worker action, freshness, nonce and load
checks without running archived code. See [implementation contract](../../../docs/ARCHITECTURE.md#worker-enrollment-heartbeat-and-retirement).

Commands from the repository root in Bash. All exited 0.

```bash
git fetch origin dev/hz-002-native-catalogue codex/catalogue-recovery-proof
git -C ../mini rev-parse HEAD
sh scripts/test-ssdb-catalogue.sh --compile-only >../heartbeat-store.log 2>&1
cargo tree --offline --manifest-path crates/horizon-workforce/Cargo.toml >../heartbeat-tree.log 2>&1
(cd crates/horizon-workforce && cargo test --locked --offline >../../../heartbeat-first.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../heartbeat-lint.log 2>&1)
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../heartbeat-grid.log 2>&1
(cd crates/horizon-workforce && cargo test --locked --offline >../../../heartbeat-tests.log 2>&1 && cargo clippy --locked --offline --all-targets -- -D warnings >../../../heartbeat-clippy.log 2>&1)
cargo test --locked --offline --manifest-path crates/horizon-auth/Cargo.toml --lib >../heartbeat-auth.log 2>&1
sh scripts/test-central-read.sh --offline-only >../heartbeat-central.log 2>&1
sh scripts/build-local.sh >../heartbeat-core.log 2>&1
cargo clippy --workspace --locked --offline --all-targets -- -D warnings >../heartbeat-corelint.log 2>&1
cargo test --locked --offline --manifest-path crates/horizon-workforce/Cargo.toml >../heartbeat-final.log 2>&1
cargo clippy --locked --offline --manifest-path crates/horizon-workforce/Cargo.toml --all-targets -- -D warnings >../heartbeat-finallint.log 2>&1
sh scripts/test-ssdb-catalogue.sh --offline-recovery >../heartbeat-grid-final.log 2>&1
sh scripts/test-central-read.sh --offline-only >../heartbeat-central-final.log 2>&1
rustfmt --edition 2021 --check crates/horizon-core/src/workforce.rs crates/horizon-auth/src/lib.rs crates/horizon-store/src/worker_approval.rs scripts/fixtures/ssdb_catalogue.rs
rustfmt --edition 2024 --check scripts/fixtures/catalogue_schema.rs
cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml --check
git diff --cached --check
```

Core passed 30 + 10, Auth 8, workforce 11, catalogue 68, GRID 4.
Central passed 86 library tests, one CLI and one separate descriptor
case. Signed package pair and standalone Sentinel package were not run.
GRID verified enrollment, a four-row assignment, revocation and a stale
transaction after worker retirement. The conflict was discarded, then
reopen showed terminal retirement, unchanged free capacity and no extra
receipt. Signature tests used a synthetic signer. No client row exchange,
live credential verification or actual worker execution took place.

### Continuation prompt

Continue H01 through H11 on the Codex branch. Check both remote heads.
Address the H08 active-zone source and Mini binding, isolation and current
placement checks without starting services or allowing execution. The
operator still supplies current zone and key custody. Preserve the no-retry
rule, test the missing live paths only in a permitted lab, and keep all
formal gates open pending evidence. No deployment. Formal score 0/11.

## Workforce receipt reconciliation after HZ-141

Source parent `1c0c664f3da083de4d983ad03cfd395ac2ded5d0`, implementation `6bda0bfc309f60a8120e341420614fd1d2c15ee0`. Explicit readback distinguishes unresolved, recorded, and revoked historical accounting. It does not grant dispatch rights or replay writes. Pinned Mini `2366bee760597e47dd683b11d387522b5d18d7a5` and SSDB `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env` and actual exit codes:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 15 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --check` — 0.

Continuation: implement authenticated Central-to-Mini handoff, worker isolation and live revocation denial using pinned upstream contracts. Verify actual receipt readback and uncertainty against native services in an authorized environment; this sandbox denies the listener. No formal gate was evaluated, score 0/11.

## Workforce placement authorization observations after HZ-142

Canonical parent `3b1147888cd4b866f95535b0c577e3864c4c110e`, implementation merge `ef3cc7556cf1a56e1eacc6c5889fe0446c9525a7`. Pinned Mini `2366bee760597e47dd683b11d387522b5d18d7a5`, SSDB `c79369139058319d808599322df94fa7bd1aa439`. Preview, heartbeat and assignment now pass their existing expiry and eligibility guard into the native placement locate/read. If a post-write observation fails, the outcome remains unknown. This is not an atomic cross-table revocation fence or destination authority.

Commands from the repository root after `source /workspace/env`, actual exit codes:

- `rustfmt --edition 2021 crates/horizon-store/src/zone.rs` — 0.
- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 15 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0, 69 store tests and offline descriptor and restore checks.
- `sh scripts/test-ssdb-catalogue.sh --nonce-ids-only` — 0, including denied authorization before native zone I/O, without a listener.
- `git diff --cached --check` — 0.

Post-I/O expiry, real signed Auth exchanges and concurrent zone retirement remain unverified. Mini CP-012 retains unqualified ANP and off-box dispatch, so no transport or execution is enabled. Formal acceptance remains 0/11.

Next builder: continue H07/H08 with upstream-authenticated Central-to-Mini contracts, worker isolation and independently authorized revocation and receipt reconciliation. Add post-I/O and concurrent-denial evidence in an authorized lab when available. Preserve unknown outcomes and do not replay mutations.

## Placement expiry during reads after HZ-143

Canonical parent `d264f178308f47536190d9784c68b9f90831002c`, implementation merge `1f908caa921c2969ac7fdb531a4052359db5f9f8`. The production lookup now uses the same testable guarded sequence for its native locate and read. Controlled closures check expiry before locate, between locate and read, after read, and after a missing locate, ensuring no result is returned and later I/O is skipped when denied. These are in-process tests, not real concurrent revocation or Auth exchanges. Mini remains pinned to `2366bee760597e47dd683b11d387522b5d18d7a5` and SSDB to `c79369139058319d808599322df94fa7bd1aa439`.

Commands run from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-store/src/zone.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — first run 101, Clippy rejected a redundant closure in the new test. Corrected and rerun 0, 70 store tests and offline descriptor and restore checks.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 15 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --cached --check` — 0.

Next builder: continue authenticated Central-to-Mini handoff, worker isolation and revocation denial. Verify real Auth/native exchanges and concurrency only in a permitted lab. Retain receipt reconciliation without mutation replay and the upstream ANP and ZERO release gates. Formal acceptance 0/11.

## Native approval revocation and stale assignment

Canonical head `d264f178308f47536190d9784c68b9f90831002c`, test commit `2b5c8b40b6918bd780437acd5079847d2b43500e`. The offline pinned SSDB-GRID engine test stages capacity and receipt updates after an approval is withdrawn, then attempts to use the stale approval row version. The native conflict aborts the uncommitted transaction. A fresh read confirms the withdrawn approval remains, capacity has its original version, and no staged receipt exists. This is a deterministic transaction interleaving, not a live concurrent service or end-to-end Auth test. GRID source `c79369139058319d808599322df94fa7bd1aa439`; Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0. Strict client Clippy and 70 store tests passed, along with four isolated engine tests including this revocation interleaving. No serving or listener.
- `git diff --check` — 0.

Next builder: continue authenticated Central-to-Mini handoff and worker isolation with the pinned upstream contracts. Exercise signed Auth decisions, live cross-process revocation and receipt reconciliation in an authorized lab. Do not replay uncertain writes or enable unqualified ANP or ZERO. Formal acceptance remains 0/11.

## HZ-144 integration with Codex branch

Canonical head `569e86994b1f870c6493eebaea4f1d8dcab488ad`, merge commit `e1e99cc64f2caaa3376e8b0fbc1cfa8f7a4a3a3a`. The existing fixed-length hexadecimal parser uses `as_chunks` after its exact 64-byte length check to satisfy the sandbox Rust 1.100 strict Clippy lint. This does not change its syntax or validation. SSDB source pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `sh scripts/test-central-read.sh --offline-only` — first run 101, existing `chunks_exact_to_as_chunks` lint. After the equivalent parser fix, rerun 0. The main library had 110 passing and 3 ignored tests, the CLI had 1 pass, and a separately selected native fixture passed. Strict Clippy passed. No listener.
- `rustfmt --edition 2021 crates/horizon-central/src/operator_plan.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0, 70 store tests and native offline descriptor and backup checks.
- `git diff --cached --check` — 0.

Next builder: continue H07/H08 authenticated Central-to-Mini handoff, worker isolation, revocation denial and receipt reconciliation, preserving unknown outcomes. HZ-144 descriptor evidence does not establish schema column types or recovered application rows. Live Auth and native service exchanges remain unverified. Formal acceptance 0/11.

## HZ-145 integration and workforce accounting time

Canonical parent `089fda842aa29f0174ec89891eea02e8c030fd53`, merge and implementation `63435eac987a2feb3dc385bebb2c1a8ceb2a0d66`. Assignment now rejects a wall-clock value outside native signed integer range rather than wrapping it; revocation uses the same checked conversion. The test includes the maximum valid native time and the first overflowing value. This is a defensive boundary and does not establish real-time synchronization or authorize a handoff. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`, GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `sh scripts/test-central-read.sh --offline-only` — 0, 111 library tests passed, 3 ignored, 1 CLI test passed, separately selected native fixture passed, strict Clippy passed. No listener.
- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 16 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --cached --check` — 0.

Next builder: continue H07/H08 authenticated Central-to-Mini handoff and worker isolation. Verify real revocation and read-only receipt reconciliation in an authorized lab, preserving unknown outcomes and upstream release gates. HZ-145 does not restore data or prove native schema types. Formal acceptance 0/11.

## Workforce freshness denial after HZ-146

Canonical parent `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation merge `5b712c3a26d5138cbb2a0a25138b5fb47aaa1061`. Assignment and heartbeat now latch a failed clock, backwards time, expired authorization or failed freshness check for the entire operation. Subsequent checks cannot revive it. The tests exercise backward and recovering time, failed validity and clock errors. This does not establish current revocation after an Auth decision or atomic placement fencing across tables. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`, GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands after `source /workspace/env` from repository root:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 17 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `sh scripts/test-central-read.sh --offline-only` — 0, 111 main library tests passed with 3 ignored, 1 CLI test and separately selected native fixture passed, strict Clippy passed. No listener.
- `git diff --cached --check` — 0.

Next builder: continue H07/H08 authenticated Central-to-Mini handoff, worker isolation and independently authorized revocation and receipt reconciliation. Verify live Auth and native service exchanges in a permitted lab, never replay unknown writes, and respect upstream ANP and ZERO release gates. Formal acceptance remains 0/11.

## Receipt interpretation for uncertain operations

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `a0c0fa7715dd5bbb63f0eb3d94f4269c977c79eb`. The read-only receipt observation can now be interpreted against the original uncertain assignment or revocation. A recorded but unrevoked receipt leaves an uncertain revocation unresolved. A revoked receipt records the prior assignment and its revocation. Missing receipts remain unresolved for either operation. No branch retries a mutation or grants execution authority. This interpretation relies on the native accounting invariant that revocation requires an existing matching receipt. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`, GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands after `source /workspace/env` from repository root:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 18 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --check` — 0.

Next builder: continue H07/H08 authenticated Central-to-Mini handoff, worker isolation, live revocation denial and receipt readback. Verify real independently authorized service exchanges in an authorized lab. Respect the pinned upstream ANP and ZERO gates and never replay an uncertain mutation. Formal acceptance remains 0/11.

## Revocation and receipt authorization continuity

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `3f3642ea8fca0637a03f38cbcdc2834780078f5c`. Revocation and separately authorized receipt reads now retain a failed authorization or clock check for the full operation. A successful revocation reply after a failed check remains mutation-unknown, and a denied read cannot become authorized after a later clock reading. This is local decision continuity, not a live revocation check after the Auth decision or an atomic cross-table fence. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`; GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 19 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --check` — 0.

Next builder: continue H07/H08 authenticated Central-to-Mini handoff and worker isolation, and verify actual signed Auth, live revocation and receipt readback in an authorized lab. Preserve unknown outcomes, do not replay writes and respect upstream ANP and ZERO release gates. Formal acceptance remains 0/11.

## Independently authorized heartbeat readback

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `ba8cb0b0c86b4dbec57a86edfbf6263c363d5b78`. Added the distinct `mcp.horizon.workforce.heartbeat.read` Auth action and a read-only workforce operation with fresh independent proofs. It compares exact worker identity and all native report fields for the retained pulse, reports matching retired records distinctly, and leaves absent or superseded reports unresolved. It never submits a heartbeat, retries an uncertain mutation or grants execution rights. The exact report digest is the stored digest of the admitted signing payload. This does not verify historical reports after a later report overwrites the row. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`; GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-auth/src/lib.rs` — 0.
- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 20 tests, including exact and mismatched report fields and retirement.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 0, 8 tests, including distinct action and scope denials.
- `git diff --check` — 0.

Next builder: wire the new action into actual Arcum Auth policy configuration only through its authorized owner, then verify genuine signed Auth decisions and native readback in an authorized lab. Continue authenticated Central-to-Mini handoff and worker isolation under upstream release gates. No live Auth exchange, native row I/O or policy grant was tested. Formal acceptance remains 0/11.

## Native heartbeat and assignment interleaving

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, test commit `0a98172db744a1f40aee2821f5aa3bbf94f57aa4`. In the pinned native GRID transaction fixture, a newer heartbeat commits before an assignment using the older worker row version. The stale assignment stages capacity and receipt changes, then receives a native conflict on the worker row. After dropping the transaction, fresh reads find the newer report, unchanged capacity version and no extra receipt. Retirement is then checked against the newer version. This is a deterministic engine-level interleaving, not a signed heartbeat exchange or a live concurrent service. GRID pin `c79369139058319d808599322df94fa7bd1aa439`; Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0, 70 store tests and four individual pinned engine tests passed, including this interleaving. Strict client Clippy passed. No server or listener.
- `git diff --check` — 0.

Next builder: continue H07/H08 authenticated Central-to-Mini handoff, worker isolation and end-to-end Auth, revocation and receipt readback in a permitted lab. Preserve unknown outcomes, do not replay writes and retain upstream ANP and ZERO gates. Formal acceptance 0/11.

## Exact heartbeat read authorization

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `d6a92540e5b4926f39fe03adb160ac3b5acf0c8a`. The independently authorized heartbeat read now uses the SHA-256 digest of the exact identity-bound signing payload as its Auth resource. This restricts the decision to the requested pulse. Earlier heartbeat readback evidence describes the first version; this change supersedes its identity-only resource binding. No actual Auth policy grant or live exchange was tested. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`, GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 20 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 0, 8 tests.
- `git diff --check` — 0.

Next builder: verify the pulse-specific Auth resource in actual signed exchanges and native readback, and continue authenticated Mini handoff, worker isolation and revocation in an authorized lab. Do not replay uncertain writes or enable unqualified ANP or ZERO. Formal acceptance remains 0/11.

## Reconstructible heartbeat read resource

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `2ba6d31641d66cd53a2145056a159d4fef0a09e0`. The public `readback_resource` derives the precise identity-bound pulse digest for independently obtaining the read authorization. The readback path uses the same function, and tests compare the original signing payload digest and changed sequence, timestamp and load. Computing this value grants no authority and verifies no signature. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`, GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 20 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --check` — 0.

Next builder: verify independently authorized signed Auth proofs and native heartbeat readback in an authorized lab; continue authenticated Central-to-Mini handoff, worker isolation and revocation. Preserve unknown outcomes and never replay mutations. Formal acceptance 0/11.

## Heartbeat read resource enrollment isolation

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, test commit `2c511247915ed36a012cb5f4ee6159a28293314b`. Additional tests show changing the physical Zero, Mini or enrolled principal changes the identity-bound pulse read resource. This is a cryptographic input test and does not establish a live peer identity or grant. Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`, GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 20 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --check` — 0.

Next builder: continue authenticated Central-to-Mini handoff, isolation and live Auth and native receipt verification in an authorized lab. Preserve unknown outcomes and never replay writes. Respect the upstream ANP and ZERO gates. Formal acceptance 0/11.

## H01 v3.7 archive licensing metadata screening

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`. Archive SHA-256 `773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f`. Python 3 standard-library ZIP CRC, file-name and common marker screening exited 0 across 198 members, with no LICENSE, LICENCE, COPYING or NOTICE named files. One HTML member contained copyright as a CSS/markup class; no license grant was identified by the screening. See `docs/V37-SOURCE-INVENTORY.md` for limits. This is not legal review or secret scanning. Owner rights clarification and dependency license review remain open. The archive was not executed.

Exact commands from repository root:

```sh
python3 - <<'PY'
import zipfile,re,hashlib
p='arcum-horizon-v37-source.zip'
with open(p,'rb') as f: print('sha256',hashlib.file_digest(f,'sha256').hexdigest())
with zipfile.ZipFile(p) as z:
 files=[x for x in z.infolist() if not x.is_dir()]
 print('files',len(files),'crc_failure',z.testzip())
 terms=re.compile(rb'(?i)\b(?:SPDX-License-Identifier|licensed under|copyright|all rights reserved|MIT License|Apache License|GNU General Public License)\b')
 matches=[]
 for i in files:
  if i.file_size<=2000000 and terms.search(z.read(i)): matches.append(i.filename)
 print('license_marker_file_count',len(matches))
 for name in matches: print(name)
 print('license_named_files',sum(bool(re.search(r'(^|/)(licen[cs]e|copying|notice)(\.|$)',x.filename,re.I)) for x in files))
PY
unzip -p arcum-horizon-v37-source.zip arcum-horizon-v37/arcum-workers-v9/public/horizon.html | rg -in 'SPDX-License-Identifier|licensed under|copyright|all rights reserved|MIT License|Apache License|GNU General Public License' | cut -c1-240
```

Both commands exited 0. Next builder: complete owner rights and dependency license review, and continue H07/H08 authenticated Mini integration, isolation and live Auth/native verification under existing release gates. Formal acceptance remains 0/11.

## H01 limited archive secret-pattern screening

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`. Archive SHA-256 remains `773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f`. The following byte scan reads all non-directory members, reports only counts, and does not execute archive contents. Each of four selected patterns matched zero files. This is not comprehensive secret detection, as described in `docs/V37-SOURCE-INVENTORY.md`.

Exact command from repository root, exit 0:

```sh
python3 - <<'PY'
import zipfile,re
rules={'private_key':rb'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----','aws_access_id':rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b','github_token':rb'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b','credential_assignment':rb'(?im)^\s*(?:password|passwd|secret_key|api_key|access_token)\s*[:=]\s*["\x27][^"\x27\r\n]{8,}["\x27]'}
with zipfile.ZipFile('arcum-horizon-v37-source.zip') as z:
 for name,rule in rules.items():
  regex=re.compile(rule)
  files=[i.filename for i in z.infolist() if not i.is_dir() and regex.search(z.read(i))]
  print(name,len(files))
PY
```

Next builder: finish broader secret and dependency license review and owner rights clarification. Continue H07/H08 authenticated Mini handoff, worker isolation and live Auth/native verification under the existing sandbox and upstream restrictions. Formal acceptance 0/11.

## H01 workforce dependency license metadata

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`. Offline locked workforce Cargo metadata reported 136 resolved packages and five with no `license` or `license_file`: local `horizon-auth`, `horizon-core`, `horizon-store`, `horizon-workforce`, and `libssdb` from GRID `c79369139058319d808599322df94fa7bd1aa439`. The pinned Mini root has a `LICENSE` entry. The inspected GRID and Horizon roots have no names beginning LICENSE, COPYING or NOTICE. This does not prove absence elsewhere, legal compatibility, or a platform-specific shipping set. See `docs/V37-SOURCE-INVENTORY.md`.

Commands from repository root, each exit 0:

```sh
source /workspace/env
cargo metadata --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --format-version 1 > /workspace/workforce-metadata.json
python3 - <<'PY'
import json,collections
x=json.load(open('/workspace/workforce-metadata.json'))
c=collections.Counter(p.get('license') or '<missing>' for p in x['packages'])
print('packages',len(x['packages']))
print('\n'.join(f'{k} {v}' for k,v in sorted(c.items())))
for p in x['packages']:
 if not p['license']: print(p['name'],p['version'],p['source'] or 'local',p['license_file'] or 'no license_file')
PY
python3 - <<'PY'
import subprocess
for label,path,ref in [('grid','/workspace/grid','c79369139058319d808599322df94fa7bd1aa439'),('mini','/workspace/mini','2366bee760597e47dd683b11d387522b5d18d7a5'),('horizon','.','HEAD')]:
 names=subprocess.check_output(['git','-C',path,'ls-tree','--name-only',ref],text=True).splitlines()
 print(label, [s for s in names if s.lower().startswith(('license','copying','notice'))])
PY
```

Next builder: review actual license texts and dependency shipping set, clarify owner rights, and continue H07/H08 authenticated Mini integration, isolation and live Auth/native verification. Formal acceptance remains 0/11.

## H01 Mini and GRID license-source observations

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`. Mini `2366bee760597e47dd683b11d387522b5d18d7a5` root LICENSE identifies Apache-2.0 for its original source and defers upstream licensing to their owners. Its SOURCE-PROVENANCE.md documents the distinction. GRID `c79369139058319d808599322df94fa7bd1aa439` `libssdb/Cargo.toml` has no license fields. A full-tree filename search for license-related basenames returned only `crates/ssdb-storage/src/logical/notice.rs`, a Rust source module. This is not a license determination. Rights for GRID and Horizon and dependency compatibility remain open.

Commands from repository root, exit 0 unless specified:

```sh
git -C /workspace/mini show 2366bee760597e47dd683b11d387522b5d18d7a5:LICENSE
git -C /workspace/mini show 2366bee760597e47dd683b11d387522b5d18d7a5:SOURCE-PROVENANCE.md
git -C /workspace/grid show c79369139058319d808599322df94fa7bd1aa439:libssdb/Cargo.toml
python3 - <<'PY'
import subprocess,re
p=subprocess.check_output(['git','-C','/workspace/grid','ls-tree','-r','--name-only','c79369139058319d808599322df94fa7bd1aa439'],text=True).splitlines()
pat=re.compile(r'(^|/)(license|licence|copying|notice)(\.[^/]*)?$',re.I)
print('matching paths', [n for n in p if pat.search(n)])
PY
```

A prior attempted `git -C /workspace/grid show c79369139058319d808599322df94fa7bd1aa439:crates/libssdb/Cargo.toml` exited 128 because the client is at `libssdb/Cargo.toml`; the corrected command above exited 0. Next builder: complete owner rights and dependency license review, and continue H07/H08 authenticated Mini handoff and lab verification. Formal acceptance 0/11.

## Combined offline verification at 6a9fba4

Source `6a9fba41910061f484cb428aee33b567e6206b19`, canonical `043758b532a53f91750a84db81156e8ad9fe92bf`. Logs and SHA-256 hashes are in `integration-6a9fba4/`. These three checks ran concurrently after `source /workspace/env` from the repository root:

- `sh scripts/test-central-read.sh --offline-only` — 0. Main library 111 passed and 3 ignored, CLI 1 passed, selected offline native fixture passed, strict Clippy passed.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0. Store 70 passed, four isolated GRID engine fixture tests passed, strict client Clippy passed.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 20 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.

Pinned GRID `c79369139058319d808599322df94fa7bd1aa439`, Mini `2366bee760597e47dd683b11d387522b5d18d7a5`. No service listener or live data path was run. The combined check does not exercise real Auth decisions, worker process isolation, signed Central-to-Mini transport or live receipt readback. Next builder: continue those H07/H08 gaps in an authorized lab, retain unknown outcomes and upstream release gates, and continue H01 rights review. Formal acceptance 0/11.

Log publication note: the first attempt to add the ignored `.log` files required `git add -f`. The subsequent `git diff --cached --check` exited 2 because one log had an extra blank line at EOF. All four retained logs were normalized to one final newline, hashes recomputed, and the check then exited 0. The test content was otherwise unchanged.

## Workforce accounting scope isolation

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, test commit `a2b437f35c91f50b96c3e4ee796f248160b4da2e`. The native accounting key tests check tenant, zone and worker isolation and reject a foreign tenant. For a shared worker, application, deployment and workload changes alter the occupancy digest while capacity and lease keys stay worker-scoped. Receipt values independently compare the exact request commitment, so a shared key is not a grant or proof of matching scope. These are unit tests on key construction, not live cross-tenant Auth or row exchange. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-store/src/worker_approval/assignment.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0, 71 store tests, native offline descriptor and restore checks, strict Clippy, no listener.
- `git diff --check` — 0.

Next builder: verify cross-tenant and application isolation through real Auth and native services in an authorized lab, and continue authenticated Central-to-Mini handoff and worker process isolation. Never replay uncertain writes or bypass upstream ANP and ZERO gates. Formal acceptance 0/11.

## Pinned native client transaction limit

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, test commit `ebcf6e0b221f84d1f4325b9e6f8ef55d2d414b24`. The official pinned libssdb encoder accepts an ordered 16-change commit and rejects 17 changes without a socket. The pinned upstream `client_wire` suite independently passes its 17-change rejection and ordered-row checks. This proves encoding boundaries only, not a live commit or column types. GRID source `c79369139058319d808599322df94fa7bd1aa439`; upstream `libssdb/tests/client_wire.rs` SHA-256 `ca7af3a937069f648710612cc3ea6ff8c97c8db125e943768a95b873d9e59e71`.

Commands from repository root after `source /workspace/env`:

- `cargo test --manifest-path /workspace/grid/Cargo.toml -p libssdb --features client --test client_wire --locked --offline` — 0, 5 pinned upstream tests.
- `rustfmt --edition 2021 crates/horizon-store/src/lib.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0, 72 store tests, strict Clippy and offline descriptor/restore checks. No listener.
- `git diff --check` — 0.

Next builder: continue native recovery and authenticated H07/H08 integration, preserve 16-row bounds, exact versions, read-only audits and unknown write outcomes. Live Auth, Mini transport, worker isolation and current schema type verification on a live system remain unverified. Formal acceptance 0/11.

## Native expected row version encoding

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, test commit `8a1e22247d8179e3d37c49f2a5f5d34c29efeee2`. A synthetic offline commit frame produced by the exact pinned libssdb encoder is checked at the documented update field positions for the exact nonzero row and expected row version. A zero expected version is rejected before I/O. The existing 16/17 change boundary is retained. This is client wire evidence, not a live update or proof of column types. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-store/src/lib.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0, 72 store tests, strict Clippy and offline descriptor/restore checks. No listener.
- `git diff --check` — 0.

Next builder: continue H07/H08 authenticated Mini handoff and native recovery. Preserve expected row versions, read-only before/after audits, the 16-row cap and unknown outcomes. Live Auth, worker isolation and actual native service exchanges remain unverified. Formal acceptance 0/11.

## Rejected backfill request identifiers

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `354808ae4893790faf73f3b492bd0a148ecd86ec`. The migration snapshot retains the ID of a submitted native backfill request after a definite rejection. A later retry or audit cannot reuse that ID; a separately prepared attempt with a fresh ID remains possible. Unknown writes still permanently restrict that snapshot to read-only diagnostics. The change does not enable cutover. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-store/src/migration_audit.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0, 72 store tests, strict client Clippy and four individual pinned GRID engine tests passed without serving.
- `git diff --check` — 0.

Next builder: continue native recovery and H07/H08 authenticated Mini integration. Preserve fresh request IDs, the 16-row cap, exact versions, read-only before/after audit and unknown outcome handling. Live native services and Auth exchange remain unverified. Formal acceptance 0/11.

## Candidate audit request history

Canonical head `043758b532a53f91750a84db81156e8ad9fe92bf`, implementation `6666ea2a6f8047e5791f90fde833354d6d566e0f`. The in-memory migration snapshot reserves all candidate audit request IDs before opening or reading the candidate. Subsequent audits and backfill commits reject IDs used by any earlier candidate audit, in addition to the existing source and write ID checks. The conservative reservation also applies when opening fails. History lasts only for that snapshot and is not durable across process restarts; operators still need fresh IDs across sessions. Unknown mutations remain read-only and no cutover is enabled. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-store/src/migration_audit.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0, 72 store tests, strict client Clippy and four isolated pinned GRID engine tests. No listener.
- `git diff --check` — 0.

Next builder: test live native audit/replay behavior in an authorized lab and continue H07/H08 authenticated Mini handoff, worker isolation and receipt reconciliation. Preserve exact versions, 16-row limit, read-only audits and unknown outcomes. Formal acceptance 0/11.

## HZ-147 combined offline integration

Canonical parent `c82c76539220ea1fad0114d80f0551c4ddb5adb0`, merge `de0f75690e38a19cd35d783e4999745aded42af9`. HZ-147 stages verified signed base bytes as a private non-executable copy. The combined branch also contains the migration request-ID history and workforce changes. No activation or deployment was attempted. Pinned GRID `c79369139058319d808599322df94fa7bd1aa439`, Mini `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`, all exit 0:

- `sh scripts/test-central-read.sh --offline-only` — 112 main library tests passed, 3 ignored, 1 CLI test and selected native fixture passed, strict Clippy. No TLS listener.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 72 store tests and four isolated GRID engine tests passed, strict client Clippy. No listener.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 20 tests passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — passed.
- `git diff --cached --check` — passed.

Next builder: continue H07/H08 authenticated Mini handoff, worker isolation and live Auth/native reconciliation in an authorized lab. Preserve no replay, fresh IDs, read-only audits and upstream release gates. The staged copy is not an installed or qualified release. Formal acceptance 0/11.

## Earlier audit IDs cannot identify a later commit

Canonical head `c82c76539220ea1fad0114d80f0551c4ddb5adb0`, test/refactor commit `ed68d084fbbf1739b0ad68f23c62a44b442b71bc`. The backfill commit ID predicate now directly includes the snapshot's earlier candidate audit IDs. The unit test rejects zero, source, current candidate and earlier candidate audit IDs and accepts a fresh ID. The in-memory history is not durable across process restarts. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-store/src/migration_audit.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 0, 72 store tests, strict Clippy and offline descriptor/restore checks. No listener.
- `git diff --check` — 0.

Next builder: continue native recovery and H07/H08 authenticated Mini handoff, worker isolation, revocation and independently authorized receipt readback. Verify live native behavior in an authorized lab and preserve unknown outcomes. Formal acceptance remains 0/11.

## HZ-148 combined offline integration

Canonical parent `7bc822a773f8b9585539c825f2d377aa14be2df0`, merge `4524f2f8b563984095cee5c29e126c8eecbe720d`. HZ-148 compares exact signed forward and separately pinned rollback candidates. The combined branch retains the migration request-ID and workforce changes. This comparison does not install or activate a release. Pinned GRID `c79369139058319d808599322df94fa7bd1aa439`, Mini `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`, all exit 0:

- `sh scripts/test-central-read.sh --offline-only` — 113 main library tests passed, 3 ignored, 1 CLI test and selected offline native fixture passed, strict Clippy. No TLS listener.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 72 store tests passed with strict client Clippy and offline descriptor/restore checks. No listener.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 20 tests passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — passed.
- `git diff --cached --check` — passed.

Next builder: continue native recovery, H07/H08 authenticated Mini handoff, worker isolation and live Auth/native reconciliation in an authorized lab. Preserve unknown outcomes, fresh IDs and upstream release gates. Formal acceptance 0/11.

## HZ-149 combined offline integration

Canonical parent `b959016a5a04ea864f6ac550a3ca5f986d9fa691`, merge `3bcf607fe95ff37d1107d924bb6716a097f66064`. HZ-149 rechecks signed installed and inert candidate bytes before forward or rollback comparison. The combined branch retains the migration request-ID and workforce work. No install, activation or service listener was attempted. GRID pin `c79369139058319d808599322df94fa7bd1aa439`, Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`, all exit 0:

- `sh scripts/test-central-read.sh --offline-only` — 113 main library tests passed, 3 ignored, 1 CLI and selected offline native fixture passed, strict Clippy.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 72 store tests and four isolated GRID engine tests passed, strict client Clippy.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 20 tests passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — passed.
- `git diff --cached --check` — passed.

Next builder: continue H07/H08 authenticated Mini handoff, worker isolation and live Auth/native reconciliation in an authorized lab. Preserve no replay, fresh IDs, read-only audits and upstream release gates. Formal acceptance 0/11.

## HZ-150 combined offline integration

Canonical parent `d48db4cc9a21f2e0543e4c6e5b899c93c39197b3`, merge `c68e6788b2c1610f5ec6dc0eb3a2d5eb159c695d`. HZ-150 defines a release selector record retaining its signer and high-water sequence across an authorized rollback. The combined branch retains the migration request-ID and workforce changes. The record is not connected to a service or deployment. Pinned GRID `c79369139058319d808599322df94fa7bd1aa439`, Mini `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`, all exit 0:

- `sh scripts/test-central-read.sh --offline-only` — 114 main library tests passed, 3 ignored, 1 CLI and selected offline native fixture passed, strict Clippy. No TLS listener.
- `sh scripts/test-ssdb-catalogue.sh --schema-only` — 72 store tests passed with strict client Clippy and offline descriptor/restore checks. No listener.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 20 tests passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — passed.
- `git diff --cached --check` — passed.

Next builder: continue H07/H08 authenticated Mini handoff, worker isolation and real Auth/native reconciliation in an authorized lab. Preserve no replay, fresh IDs, read-only audits and upstream release gates. Formal acceptance 0/11.

## Independently authorized worker retirement

Canonical head `d48db4cc9a21f2e0543e4c6e5b899c93c39197b3`, implementation `3c899f5de01a1408f60480767b2dc89922e6f197`. The workforce layer now exposes a terminal retirement operation requiring the separate `mcp.horizon.workforce.worker.retire` Auth action over the exact identity digest and distinct fresh native request IDs. It reads the row under the decision, rejects a mismatched or already retired identity, writes with the observed native version, and treats an uncertain or late successful reply as mutation-unknown. It remains available after zone retirement. It does not revoke existing leases, check current Auth revocation after a decision, or grant execution. No Auth policy or grant was modified. GRID pin `c79369139058319d808599322df94fa7bd1aa439`, Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-auth/src/lib.rs` — 0.
- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 21 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 0, 8 tests including action separation.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0, 72 store tests and four isolated GRID engine tests, including retirement conflict, strict Clippy. No listener.
- `git diff --check` — 0.

Next builder: provision the new scoped action through the Auth owner and verify actual signed Auth, native retirement, concurrency and reconciliation in an authorized lab. Continue authenticated Central-to-Mini handoff and worker process isolation under upstream release gates. Formal acceptance 0/11.

## HZ-151 and authorized retirement readback

Canonical parent `f1fc1ec715998bd627d06116e4327c71fb5298bf`, merge/implementation `a2bad0e9ea0894ed6a0e66cc19f2dc7181978d1e`. HZ-151 rehearses an offline selector with exclusive writer and atomic replacement, without service activation. The workforce layer adds independently authorized `mcp.horizon.workforce.worker.read` for read-only retirement reconciliation. An exact matching tombstone confirms retirement. Missing or still-active rows remain unresolved; a foreign identity is rejected. No heartbeat is needed and no mutation is retried. No Auth policy or grant was changed. GRID pin `c79369139058319d808599322df94fa7bd1aa439`, Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`, all exit 0:

- `rustfmt --edition 2021 crates/horizon-auth/src/lib.rs` and `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml`.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 22 tests passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — passed.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 8 tests passed, including independent workforce actions.
- `sh scripts/test-central-read.sh --offline-only` — 115 main library tests passed, 3 ignored, 1 CLI and selected offline native fixture passed, strict Clippy. No listener.
- `git diff --cached --check` — passed.

Next builder: provision scoped worker read and retirement policy through Auth ownership and verify signed Auth, native readback and concurrency in an authorized lab. Continue authenticated Mini handoff and worker process isolation without replay or bypassing upstream gates. Formal acceptance 0/11.

## Native retirement before first heartbeat

Canonical head `f1fc1ec715998bd627d06116e4327c71fb5298bf`, test commit `e1c9a17d3d1b84805229595aaee5a5b31eeeab6e`. The pinned GRID engine fixture enrolls an identity with sequence zero and no report, retires it with its exact observed version, reopens the native transaction and reads the tombstone. A stale first-heartbeat update using the enrollment version conflicts and cannot resurrect it. This is an engine-level deterministic test, not a signed Auth exchange or live client readback. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0 on both the initial and final test versions. The final version uses a syntactically valid stale first-heartbeat row; 72 store tests and four pinned engine tests passed, with strict Clippy and no listener.
- `git diff --check` — 0.

Next builder: verify independently authorized retirement and readback through real Auth and native services in an authorized lab, and continue authenticated Mini handoff and process isolation. Never replay unknown writes. Formal acceptance 0/11.

## Independently authorized worker enrollment

Canonical head `f1fc1ec715998bd627d06116e4327c71fb5298bf`, implementation `74f848edac1c5b24fc1c6d401c97009d8e04bbbc`. The workforce layer adds a separate `mcp.horizon.workforce.worker.enroll` Auth action for the exact identity digest. Enrollment inserts into an operator-reserved native row and uses distinct request IDs and independent active-placement observations before and after the write. A lost or late reply or changed placement remains mutation-unknown. A separately authorized `worker.read` operation reconciles exact identity as absent, enrolled or enrolled-and-retired without another write. Enrollment itself does not approve a package, execute work, confer a destination permit or atomically fence the separate zone table. No Auth policy or grant was changed. GRID pin `c79369139058319d808599322df94fa7bd1aa439`, Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`, all exit 0:

- `rustfmt --edition 2021 crates/horizon-auth/src/lib.rs` and `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml`.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 23 tests passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — passed.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 8 tests passed, including distinct workforce actions.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 72 store tests and four isolated GRID engine tests passed, strict client Clippy. No listener.
- `git diff --check` — passed.

Next builder: provision the independent Auth scopes through their owner and verify signed decisions, native enrollment/readback and concurrent retirement in an authorized lab. Continue authenticated Mini handoff and worker process isolation without replaying uncertain writes or bypassing upstream gates. Formal acceptance remains 0/11.

## Worker enrollment and retirement uncertain outcomes

Canonical head `f1fc1ec715998bd627d06116e4327c71fb5298bf`, implementation/test `8a851dfd2e468b1a8273ec390aaa165af951c0b9`. Enrollment and retirement now use one outcome mapping. Tests verify that a native unknown outcome remains unknown regardless of later authorization, and a successful reply after authorization expires is also unknown. A definite native rejection maps to a storage error; no path retries. Enrollment still independently observes placement after an acknowledged write. These tests do not exercise live native or Auth services. GRID pin `c79369139058319d808599322df94fa7bd1aa439`, Mini pin `2366bee760597e47dd683b11d387522b5d18d7a5`.

Commands from repository root after `source /workspace/env`:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 24 tests.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` — 0.
- `git diff --check` — 0.

Next builder: verify actual signed Auth decisions, enrollment/retirement native transactions and independent readback in an authorized lab. Continue authenticated Mini handoff and worker process isolation under upstream gates. Formal acceptance 0/11.

## Native retired worker identity reservation

Canonical head `f1fc1ec715998bd627d06116e4327c71fb5298bf`, test commit `df5c8578343035c925e611017c3f2b58e48bd487`. The pinned GRID engine fixture attempts to insert a new row with the unique key of a worker retired before its first heartbeat. The engine returns its unique-index error, the replacement row remains absent, and the retired row and indexes remain intact after reopening. This is an isolated engine test, not a live Auth or client exchange. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0, 72 store tests, strict client Clippy and four isolated pinned GRID engine tests. No listener.
- `git diff --check` — 0.

The first scripted edit exited 1 because its source-text assertion did not match formatted code. The shell continued to run the existing offline tests, which passed, then `git commit` exited 1 because there were no changes. The corrected edit and test above passed. Next builder: verify signed Auth, native enrollment and retirement/readback in an authorized lab, and continue Mini handoff and process isolation. Formal acceptance 0/11.

## Native scoped worker keys

Canonical head `f1fc1ec715998bd627d06116e4327c71fb5298bf`, test commit `023b526f2188bb24cc5147a90744ee5225932ba4`. The pinned GRID engine fixture preserves a retired worker tombstone while inserting the same worker name under a different tenant key and a different zone key. Fresh reads verify both new values, the committed row version, the original tombstone and indexes. This checks native unique-index and key behavior in one private rack, not access control, process isolation or signed Auth. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 0, 72 store tests and four isolated GRID engine tests passed, strict client Clippy. No listener.
- `git diff --check` — 0.

Next builder: verify actual cross-tenant Auth and native read/write denial, signed enrollment/retirement and independent reconciliation in an authorized lab. Continue authenticated Mini handoff and worker process isolation without replaying uncertain writes or bypassing upstream gates. Formal acceptance 0/11.

## Application intent signature field binding after HZ-216

Canonical parent `6b8287f412043590e9a7d5598c2841def509211f`, test commit `227d31d8ae46715d8d7e384b9139043089a0adcb`. Additional real Ed25519 signature tests reject changes to the intent nonce, payload digest, destination zone, worker, creation time and payload length. This establishes signature binding for these synthetic inputs. It does not establish issuer key provenance, a current grant or an authorized live write. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-central/src/intent_signature.rs` — 0.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 0. Main library 135 passed and 3 ignored, CLI 1 passed, selected native fixtures and strict Clippy passed. No listener.
- `git diff --check` — 0.

Next builder: qualify independent issuer policy and application key provenance, without treating introspection as a key assertion. Confirm pinned Mini/AMF contracts, preserve no replay and continue other independent acceptance gaps. Formal acceptance remains 0/11.

## Intent reconciliation denial before native I/O

Canonical parent `28657f1a94f80e378ecfca6f8a52958182465f0e`, test commit `2e8d4b5ca8b8f234baae7ea89deed9daf6403ddd`. The pinned native-descriptor fixture now checks zero submission ID, aliasing of submission and either read ID, duplicate read IDs, denied read authority, and foreign destination tenant. Each rejects before native socket I/O. The fixture confirms no socket exists. This does not exercise a live issuer, client/server exchange, or exact/conflicting/missing row readback. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 scripts/fixtures/ssdb_catalogue.rs` — 0.
- `sh scripts/test-ssdb-catalogue.sh --nonce-ids-only` — 0. 91 store tests and strict Clippy passed; native descriptor fixture reported the reconciliation denials. No listener.
- `git diff --check` — 0.

Next builder: qualify issuer policy and independently sourced application key provenance, and exercise exact/conflicting/missing reconciliation in an authorized lab. Continue H01–H11 without replaying uncertain writes or bypassing upstream gates. Formal acceptance remains 0/11.

## Independently authorized intent reconciliation

Canonical parent `9dbad509535b21e77bfa4527289a14a2e90923f6`, implementation `78925f8cd9143542f0b95e14b9a3080e227e28a6`. Central now composes the read-only native reconciliation with a separate `mcp.horizon.application.intent.read` Auth decision over the exact immutable intent digest. The trusted Central caller supplies the independent subject and continuing authority check. Native submission and read IDs are checked for zero and aliasing before Auth, scope is checked before Auth, and authorization plus monotonic trusted time are rechecked around disclosure. A failed read guard remains denied during that operation. No mutation or retry is issued; not-observed remains unresolved. This does not prove the app signing key's issuer provenance, provide current execution permission, or configure an Auth grant. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-auth/src/lib.rs` and `rustfmt --edition 2021 crates/horizon-central/src/intent_writer.rs` — 0.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 0, 11 tests.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — final 0, 136 main library tests passed, 3 ignored, 1 CLI test passed, selected offline native fixtures and strict Clippy passed. One intermediate run exited 101 with E0716 due to a short-lived closure; binding the closure fixed it and the final run passed.
- `sh scripts/test-ssdb-catalogue.sh --nonce-ids-only` — 0, 91 store tests and native descriptor denial fixture passed, strict Clippy, no listener.
- `git diff --check` — 0.

Next builder: qualify the independent read scope and application key provenance with the actual issuer owner, and verify signed Auth and exact/conflicting/missing native reads in an authorized lab. Continue independent H01–H11 gaps without replaying uncertain writes or bypassing upstream gates. Formal acceptance 0/11.

## Bidirectional intent action separation

Canonical parent `3e8ba3e520d76263f508fb30dd80d94922a98f17`, test/documentation commit `e6f74f84e2d1bbef2d1d7a47d172ac17eae333c4`. The Auth unit test now confirms that an intent-read token scope and an intent-read decision cannot authorize an intent-record operation. Existing tests cover the reverse, exact resource and missing proofs. The federation guide explains the independently scoped read, trusted subject, unknown outcome and issuer provisioning boundary. No actual issuer policy or grant was changed. GRID pin `c79369139058319d808599322df94fa7bd1aa439`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 crates/horizon-auth/src/lib.rs` — 0.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 0, 11 tests.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 0, 136 main library tests passed, 3 ignored, 1 CLI test and selected native fixtures passed, strict Clippy. No listener.
- `git diff --check` — 0.

Next builder: qualify issuer policy and independent application key provenance and exercise live exact/conflicting/missing readback in an authorized lab. Continue H01–H11 without replaying uncertain writes or bypassing upstream gates. Formal acceptance 0/11.

## Pinned Mini and AMF application key provenance inspection

Canonical source `8dcdd2491f16284eca46cbed708852218b947cc1`. Inspected Mini `2366bee760597e47dd683b11d387522b5d18d7a5` contracts and AMF adapter, and AMF `a71d5aa57d01c752aba6074050e9cb1c13415643` contracts, guard and Auth MCP adapter. The AMF adapter explicitly delegates token verification to Arcum Auth and does not define signing-key discovery. The inspected normalized claim and invocation structures do not provide an application intent verification key. Mini's inspected guard wrapper is a laboratory adapter and its membership metadata does not confer a grant. This is source inspection, not proof that no other upstream mechanism exists, a real Auth decision, an issuer key binding or acceptance. No upstream source was modified or executed.

Commands from repository root, exit 0:

- `git clone --no-checkout https://github.com/TEST11R/arcum-amf.git /workspace/amf-reference`.
- `git -C /workspace/amf-reference rev-parse a71d5aa57d01c752aba6074050e9cb1c13415643^{commit}` — exact pin.
- `git -C /workspace/mini rev-parse HEAD` — `2366bee760597e47dd683b11d387522b5d18d7a5`.
- `git -C /workspace/amf-reference show a71d5aa57d01c752aba6074050e9cb1c13415643:crates/amf-core/src/arcum_auth_mcp.rs | sha256sum` — `6d87ce445e01a05070fe82edec66b683282b7a19c663e24e63c3e3ebd538bb4f`.
- `sha256sum /workspace/mini/crates/mh-amf/src/lib.rs /workspace/mini/crates/mh-contracts/src/lib.rs` — respectively `c8daac3b14bfcef29063cb31f654d6473d5d487c17a64e96438df1e14084c102` and `d732e825fb62b6d6835ce59680717f0e7aefa033b4cd186826240e750a7628bc`.
- `git -C /workspace/amf-reference show a71d5aa57d01c752aba6074050e9cb1c13415643:crates/amf-contracts/src/lib.rs` and `git -C /workspace/amf-reference show a71d5aa57d01c752aba6074050e9cb1c13415643:crates/amf-guard/src/lib.rs` — inspected exact sources.

Next builder: identify or qualify the issuer-owned application key binding independently; do not substitute introspection status, metadata or a caller-provided key. Continue independent H01–H11 work under the existing sandbox and upstream gates. Formal acceptance 0/11.

## Pinned Auth key-binding source inspection

Canonical source `0fc355cd3fd93d19211ce3e89e6f1d1697df7971`. Inspected Arcum Auth `92272950898602ae463ea1f7c25468e409ca6694`. Its introspection implementation returns active, tenant, principal, scope, expiry and audience. The DPoP implementation validates an Ed25519 proof, token hash and token-bound thumbprint; the credential's enforcement path compares the proof thumbprint to the stored token binding. The inspected PQ statement signs a SPIFFE identifier with the authority's own ML-DSA-65 key and explicitly marks the result unqualified. These facts do not prove that a DPoP proof key, authority PQ key or introspection response is the application's independently approved Ed25519 intent verification key. Source inspection does not establish that no other mechanism exists or qualify live issuer behavior.

Commands from repository root, all exit 0:

- `git clone --no-checkout https://github.com/TEST11R/arcum-auth.git /workspace/auth-reference`.
- `git -C /workspace/auth-reference rev-parse 92272950898602ae463ea1f7c25468e409ca6694^{commit}` — exact pin.
- `git -C /workspace/auth-reference show 92272950898602ae463ea1f7c25468e409ca6694:crates/arcum-core/src/authority/standards.rs | sha256sum` — `50da2375535ea955e946c5ada202bb8651a822ba7fdeaad922e3c0563fa59f05`.
- `git -C /workspace/auth-reference show 92272950898602ae463ea1f7c25468e409ca6694:crates/arcum-core/src/authority/platform.rs | sha256sum` — `32a2f6b0dec5fef14098f3919c7d3bd1b4452a2101fa7feb967d83c32de3ccbe`.
- `git -C /workspace/auth-reference show 92272950898602ae463ea1f7c25468e409ca6694:crates/arcum-core/src/statement.rs | sha256sum` — `a1c011f8cb1181545daf212aa40067ce64c5235b9fa26aae9341882ac03c7c14`.
- `git -C /workspace/auth-reference show 92272950898602ae463ea1f7c25468e409ca6694:crates/arcum-core/src/protocols.rs` and `git -C /workspace/auth-reference show 92272950898602ae463ea1f7c25468e409ca6694:crates/arcum-core/src/authority/bulk.rs` — inspected exact sources.

Next builder: identify and qualify an issuer-owned application intent key binding and live scope/revocation policy; do not substitute token possession or authority keys. Continue independent H01–H11 work under the sandbox and upstream gates. Formal acceptance 0/11.

## Pinned AMF parser compatibility

Canonical parent `b6c12d8e202d34914ac93d49c09f4a862beeb72f`, implementation `0d0bbdeb9cb9e592f2a98ce5c5d6b5721f344f31`. A disposable offline fixture tests Central's `Name` and `OperationName` against `amf-contracts::Identifier` at AMF `a71d5aa57d01c752aba6074050e9cb1c13415643`, the exact Mini pin. It covers all ASCII characters in selected positions, empty and maximum-length boundaries, and selected Unicode and HTTP values. Both tests passed. This is bounded parser compatibility, not exhaustive language equivalence, live AMF execution, issuer key provenance or authorization. A temporary Cargo lockfile is generated offline from the local registry cache; no production dependency pins were changed.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 scripts/fixtures/amf_contract_parity.rs` — 0.
- `AMF_SOURCE=/workspace/amf-reference sh scripts/test-amf-contract-parity.sh` — initial 101 because test-only imports were visible to strict Clippy. The imports were scoped to tests. Final run 0, two tests and strict Clippy passed, no listener.
- `git diff --check` — 0.

Next builder: qualify issuer-owned application key provenance and live Auth/native reconciliation, and continue independent H01–H11 gaps. Do not infer an execution grant from parser compatibility or bypass upstream transport gates. Formal acceptance 0/11.

## Pinned AMF invocation and Central intent shape

Canonical parent `e28af018ec5f58d1b4363f1bfaf719f8d52d7ed2`, test commit `674597bac74c2acacedfc7686255f45bc3daaee3`. The isolated fixture constructs actual Central `IntentBinding` and pinned AMF `InvocationScope` values. Both reject a zero nonce and zero revision. Central rejects an all-zero payload digest and a cross-tenant destination, while the inspected AMF shape validation accepts the zero hex digest and has no destination-tenant field. The test does not assert that the two revision fields have equivalent semantics, map an operation for dispatch, establish issuer key provenance, or grant authority. AMF pin `a71d5aa57d01c752aba6074050e9cb1c13415643`.

Commands from repository root after `source /workspace/env`:

- `rustfmt --edition 2021 scripts/fixtures/amf_contract_parity.rs` — 0.
- `AMF_SOURCE=/workspace/amf-reference sh scripts/test-amf-contract-parity.sh` — 0, three tests and strict Clippy passed. The isolated fixture generated a temporary lockfile offline. No listener or production dependency change.
- `git diff --check` — 0.

Next builder: retain Central's additional checks when integrating the real AMF contract. Qualify issuer-owned application key provenance and live authorization independently. Continue H01–H11 without replaying unknown mutations or bypassing upstream release gates. Formal acceptance 0/11.

## Offline native zone schema type inspection

Canonical parent `4deecbd03279f23e46413c861e0e82a4ff9fcce3`, fixture commit `f27f1366a7ba303d6472d9a28cebd4ac148d1725`. The pinned SSDB-GRID engine `c79369139058319d808599322df94fa7bd1aa439` inspects the physical schema of a disposable zone table: three unique, non-null text columns followed by non-null integer and boolean columns. A second disposable table has the same five-column width but a bytes fourth column; the inspection distinguishes its type. This verifies the offline fixtures' native schema, not live schema types, Central rejection of the wrong type, or authorization for migration or cutover. The client descriptor exposes only the count, which cannot establish types.

Commands from the repository root after `source /workspace/env`, exit 0:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs`.
- `HZ_EXACT_SCHEMA=1 sh scripts/test-ssdb-catalogue.sh --schema-only` — 91 store tests and the physical schema fixture passed.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 91 store tests and four isolated native engine fixtures passed.
- `git diff --check` and `git diff --cached --check`.

No listener, deployment or cutover was enabled. Next builder: establish a supported way to verify live column types and qualify actual legacy-to-candidate recovery and read-only auditing without retrying uncertain writes. Formal acceptance remains 0/11.

## Offline post-commit stale version denial

Canonical parent `9b9a71956c5694d4013fec2199e07c9d411db632`. The disposable interrupted-backfill fixture now attempts a negative storage operation using a row version captured before the first 16-row batch committed. The pinned SSDB-GRID engine `c79369139058319d808599322df94fa7bd1aa439` reports a conflict. Subsequent existing checks compare every restored row and version, then verify the original rows before completing only the remaining row. The attempted stale write is an isolated negative test, not a policy to replay uncertain client writes. This does not qualify live Central recovery or cutover.

Commands from the repository root after `source /workspace/env`, exit 0:

- `rustfmt --edition 2024 scripts/fixtures/catalogue_schema.rs`.
- `sh scripts/test-ssdb-catalogue.sh --offline-recovery` — 91 store tests and four isolated native engine fixtures passed.
- `git diff --check`.

Next builder: qualify the supported live schema-type and recovery paths, issuer-owned application key provenance, and independent authorization while preserving read-only audits, version checks and unknown-write handling. Continue H01–H11 without deployment or bypassing upstream gates. Formal acceptance remains 0/11.

## Workforce revocation receipt observation

Canonical parent `c393f6a320095ab48fb473d3ae6e044da7571f26`. The independently authorized workforce readback records whether the exact lease receipt is revoked, but the receipt has no identity for the revocation request. Rename the public `Resolution::RevocationRecorded` variant to `Resolution::ReceiptRevoked` and document that observation does not attribute the state to the original uncertain attempt. This is a source compatibility change for consumers of the old variant. It adds no mutation, retry or execution authority and does not establish live Mini or Auth behavior.

Commands from the repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml -- --check`.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 27 passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --all-targets --locked --offline -- -D warnings`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 136 Central library tests passed, 3 ignored, CLI and selected fixture tests passed, strict Clippy passed.
- `git diff --check`.

Next builder: qualify issuer-owned key provenance and real independently authorized receipt readback; distinguish observed terminal state from proof of a particular request, and never replay uncertain writes. Continue H01–H11 under existing upstream and sandbox gates. Formal acceptance remains 0/11.

## Workforce reconciliation request ID separation

Canonical parent `0775606077d775b0a78a0f7ea2352498474e39d6`. The workforce receipt reconciliation API now requires the retained original attempt IDs: nine operation IDs for revocation, and those plus four placement IDs for assignment. It rejects zero or duplicated IDs across the original and two new read IDs before authorization or native I/O. Tests cover a distinct pair, aliasing every original assignment ID, duplicate read IDs and a zero read ID. This changes the Rust API; callers must retain and supply the actual original IDs, which the value itself cannot authenticate. The ordinary authorized historical receipt read remains independent of a particular uncertain attempt. This does not prove live readback or attribute an observed revocation to a particular request, and introduces no retry.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` and `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml -- --check`.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 28 passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --all-targets --locked --offline -- -D warnings`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 136 Central library tests passed, 3 ignored, CLI and selected fixtures passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: integrate reliable retention of original IDs with real separately authorized readback and qualify issuer key provenance, Mini handoff, and live native behavior. Keep uncertain outcomes unresolved without replay, and preserve sandbox and upstream release gates. Formal acceptance remains 0/11.

## Worker readback request ID separation

Canonical parent `0122d6e76e3bf45ef3a2b264585a61d5655c4afb`. Enrollment, heartbeat and retirement reconciliation now reject zero or duplicate IDs across fresh readback and the retained original operation. Enrollment and heartbeat also check the four original placement-read IDs. The guard runs before Auth or native I/O. This changes the Rust API: callers must retain and provide the actual original IDs; the values do not authenticate their own history. Tests cover successful distinct IDs, aliases, duplicates and zero IDs. No write or retry is introduced; actual live readback remains unverified.

Commands from the repository root after `source /workspace/env`:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml` — 0.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 0, 29 passed on final run.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --all-targets --locked --offline -- -D warnings` — initial exit 101 for eight function arguments; grouped original IDs into a typed value, final exit 0.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 0, 136 Central library tests passed, 3 ignored, CLI and selected fixtures passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check` — 0.

Next builder: integrate reliable retention of the true original IDs with live independently authorized readback, and qualify Mini handoff and issuer key provenance. Preserve unknown-write handling, sandbox constraints and upstream release gates. Formal acceptance remains 0/11.

## Application intent reconciliation original IDs

Canonical parent `7487ff6fd7d44dc20890923d9868e54e1b99cf96`. Intent reconciliation previously rejected overlap with the submission ID but did not check the original policy and placement observation IDs. It now checks both fresh read IDs against all eleven original IDs and rejects zeros and duplicates before Auth or native I/O. `Attempt::original_ids` captures these values before submission, but provides no durable retention or authentication of their history. This changes the Rust readback API. It issues no mutation and does not prove live readback, issuer policy, or a particular uncertain write's outcome.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-central/Cargo.toml`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — final run: 137 Central library tests passed, 3 ignored, CLI and selected fixture tests passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: integrate trustworthy retention of original attempt IDs and independently authorized live readback, and qualify issuer key provenance and Mini handoff. Do not retry unknown writes or bypass sandbox and upstream gates. Formal acceptance remains 0/11.

## Pinned Mini AMF laboratory guard

Canonical parent `07894c9d80249d8d67bf60496aaf27a68e85860b`. A disposable fixture builds Mini `2366bee760597e47dd683b11d387522b5d18d7a5` and its exact AMF pin `a71d5aa57d01c752aba6074050e9cb1c13415643` from git archives. Its `LaboratoryGuard::memory` denies cross-tenant and altered-payload scopes, permits an exact scope once, denies replay, and denies a revoked scope. The test uses AMF's in-memory test store and its own vendored libssdb dependency, not the pinned GRID server or a live Mini/Auth session. It does not establish actual Central-to-Mini identity mapping, issuer key provenance, worker isolation, a dispatch grant, or live revocation. No production dependency was changed and no listener was opened.

The temporary Mini manifest resolves its four unchanged pinned AMF packages to the matching local archive. The fixture copies Mini's lockfile to retain its pinned, yanked serde version, updates local package paths offline, then runs with the resulting lock. Registry artifacts must already be cached.

Commands from repository root after `source /workspace/env`:

- Scratch `cargo generate-lockfile --manifest-path /workspace/scratch/mini-guard/Cargo.toml --offline` against Mini git dependency — exit 101, AMF git object unavailable to Cargo offline. Retrying with `CARGO_NET_GIT_FETCH_WITH_CLI=true` — exit 101, unauthenticated GitHub fetch failed.
- After resolving exact local source archives, the same offline lock generation — exit 101 because pinned serde 1.0.229 is yanked. Copying the pinned Mini lock and running `cargo test --manifest-path /workspace/scratch/mini-guard/Cargo.toml --offline --no-run` — exit 101 because registry artifacts were missing.
- `cargo test --manifest-path /workspace/scratch/mini-guard/Cargo.toml --no-run` — exit 0, downloaded missing registry artifacts into the task cache and built the disposable probe.
- `rustfmt --edition 2021 scripts/fixtures/mini_amf_guard.rs` — exit 0.
- `MINI_SOURCE=/workspace/mini AMF_SOURCE=/workspace/amf-reference sh scripts/test-mini-amf-guard.sh` — exit 0, fixture passed twice including locked offline run, strict Clippy passed.
- `git diff --check` and `git diff --cached --check` — exit 0.

Next builder: use this only as bounded upstream guard evidence; qualify independently authorized Central-to-Mini identity and invocation mapping, real issuer key provenance, persistent storage and revocation under the allowed lab conditions. Preserve unknown-write handling and upstream gates. Formal acceptance remains 0/11.

## Central intent and Mini scope projection gap

Canonical parent `3e34e972a5499990e13ac4950ec8e759951c9a41`. A disposable fixture builds the actual Central `IntentBinding` and pinned Mini `mh_amf::invocation`. Two distinct, well-shaped Central bindings differ in application deployment, destination zone, worker, catalogue revision and workflow revision, yet yield the same Mini invocation under the fixture's illustrative projection of tenant, app, service, operation, payload, nonce, expiry and grant revision. This demonstrates that this particular projection loses information; it is not an approved mapping, not an exhaustive proof that no safe binding exists, and does not identify a production dispatch path. The application key and issuer identity are not qualified by this test. No grant or handoff is enabled.

The fixture uses Mini `2366bee760597e47dd683b11d387522b5d18d7a5`, AMF `a71d5aa57d01c752aba6074050e9cb1c13415643`, a disposable local dependency graph and the same in-memory guard limitations as the preceding evidence. The local Central package is added only to this test graph.

Commands from repository root after `source /workspace/env`, exit 0:

- `rustfmt --edition 2021 scripts/fixtures/mini_amf_guard.rs`.
- `MINI_SOURCE=/workspace/mini AMF_SOURCE=/workspace/amf-reference sh scripts/test-mini-amf-guard.sh` — two tests passed in both offline runs; strict Clippy passed.
- `printf payload | sha256sum` — `239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5`.
- `git diff --check` and `git diff --cached --check`.

Next builder: establish an independently authenticated, exact binding for every Central field required by destination policy, with issuer-owned key provenance and revocation. Do not infer it from the illustrative projection, enable dispatch, replay unknown writes, or bypass sandbox and upstream gates. Formal acceptance remains 0/11.

## Locked Mini laboratory fixture dependencies

Canonical parent `88458c874e888074220b9b41fd6f2ddec4b6e0f3`. The disposable Mini/AMF fixture now uses the checked-in `scripts/fixtures/mini_amf_guard.lock` (SHA-256 `1605261e2d835c6747d2de052953a7fa40c2c80f5a511fe2540f52a18fd7181f`) and only locked offline Cargo commands. The lock was derived from the pinned Mini lock with local paths to the exact archived Mini and AMF sources and the Central core test dependency. It retains upstream's yanked serde 1.0.229; the checksum is pinned and artifacts must be available in the local Cargo cache. This is a test-only graph including AMF's vendored libssdb, not a production dependency change or proof of live behavior.

Commands from repository root after `source /workspace/env`:

- `cargo generate-lockfile --manifest-path /workspace/scratch/mini-guard/Cargo.toml --offline` — exit 101: fresh resolution rejects yanked serde 1.0.229 even though the copied upstream lock contains it.
- `cargo test --manifest-path /workspace/scratch/mini-guard/Cargo.toml --offline --no-run` — exit 0, updated local path packages while retaining the copied lock; scratch binary emitted unused-dependency warnings.
- `MINI_SOURCE=/workspace/mini AMF_SOURCE=/workspace/amf-reference sh scripts/test-mini-amf-guard.sh` — exit 0, two tests and strict Clippy passed with `--locked --offline`.
- `sha256sum scripts/fixtures/mini_amf_guard.lock`, `git diff --check` and `git diff --cached --check` — exit 0.

Next builder: qualify the independently authenticated Central-to-Mini field binding, issuer key provenance, live revocation and persistent SSDB under permitted lab conditions. Preserve unknown-write and upstream release gates. Formal acceptance remains 0/11.

## Workforce attempt ID capture

Canonical parent `ba3d3e088f8f71e48cbd5f933cf6c05048d792ae`. Assignment and enrollment attempts now expose a snapshot of their operation and placement IDs before they are moved into a write; revocation and heartbeat have capture helpers for the IDs passed to their operations. Assignment and revocation snapshots can be borrowed by the existing independently authorized receipt reconciliation API. These values carry no authority, do not prove submission and are not durable; callers must retain the correct snapshot across an uncertain result. Retirement IDs are already a copyable fixed array. No mutation, retry or execution permission is introduced.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-workforce/Cargo.toml`.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 29 passed.
- `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --all-targets --locked --offline -- -D warnings`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 137 Central library tests passed, 3 ignored, CLI and selected fixtures passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: wire reliable, protected retention of the actual snapshots to real separately authorized readback, and qualify issuer key provenance, Mini handoff and persistent native behavior. Do not replay uncertain writes or bypass sandbox and upstream release gates. Formal acceptance remains 0/11.

## Central intent commitment in Mini laboratory guard

Canonical parent `f5e2eb352594fc938a5598e6af2115595e0cc68f`. The disposable fixture now computes the actual Central `horizon_store::intent::intent_digest` for the two distinct Central records from the scope projection example. It passes each digest as the test argument to pinned Mini's invocation builder. The in-memory AMF guard denies the changed digest against the exact test grant, permits the matching invocation once and denies replay. This demonstrates the tested commitment distinguishes these two records within that laboratory scope. It is not an approved application-payload or dispatch mapping: Mini hashes the supplied argument, and the experiment does not deliver the application's payload, authenticate the commitment or key, include the separate policy stamp, verify current placement or qualify live revocation and storage. No production dependency or runtime path was changed.

The fixture uses Mini `2366bee760597e47dd683b11d387522b5d18d7a5`, AMF `a71d5aa57d01c752aba6074050e9cb1c13415643` and Central's pinned store dependency. Its updated test lock SHA-256 is `2178f51319c7bab58937ffb2e9bdbe25761d032f3ec503ef4000363c17a1d8d5`. AMF's test graph also contains its vendored libssdb; no live server or listener was opened.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo test --manifest-path /workspace/scratch/mini-guard/Cargo.toml --offline --no-run` — updated the disposable lock with Central's actual store dependency.
- `rustfmt --edition 2021 scripts/fixtures/mini_amf_guard.rs`.
- `MINI_SOURCE=/workspace/mini AMF_SOURCE=/workspace/amf-reference sh scripts/test-mini-amf-guard.sh` — two tests and strict Clippy passed with `--locked --offline`.
- `sha256sum scripts/fixtures/mini_amf_guard.lock`, `git diff --check` and `git diff --cached --check`.

Next builder: design and qualify the actual authenticated payload and policy binding with the independent issuer and Mini owners, then test revocation and isolation against the real allowed lab services. Do not interpret this experiment as dispatch authority or retry unknown writes. Formal acceptance remains 0/11.

## Gateway access denial latch

Canonical parent `476d4f3400b4a297ebc4f081e93725f7b42f8485`. `RequestAccess` now starts its time observation before Auth and permanently closes the request-local window after a failed validation, clock error, zero time, or observed wall-clock rollback. A later successful observation cannot revive the same evidence. Tests cover denial, rollback and clock failure followed by otherwise valid observations. This is a local non-listening boundary; it does not qualify a real ingress, live issuer revocation, or cross-process policy. The issuer decision itself still uses wall-clock expiry, and an expiry followed by rollback entirely between observations is not detected by this latch. A monotonic expiry bound for the issuer decision remains to be qualified.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-central/Cargo.toml`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 138 Central library tests passed, 3 ignored, CLI and selected fixture tests passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: bind issuer decision expiry to a conservative monotonic deadline, validate real issuer revocation and local ingress, and continue H01–H11 without enabling dispatch, publication or deployment before their gates. Formal acceptance remains 0/11.

## Gateway Auth monotonic expiry bound

Canonical parent `c4a74f56946e4bd4822af64d0e85d3923d703135`. `GatewayDecision` now exposes its issuer expiry as a checked system time. Request access records an `Instant` before reading wall time and before contacting Auth, rounds the millisecond wall observation up, and derives a conservative monotonic deadline from that initial observation and the issuer expiry. At or after the deadline the existing latch closes even if wall time appears to have moved back between checks; overflow or unrepresentable times fail closed. A deterministic test checks the rounding, exact boundary and permanent denial. The existing wall-clock expiry and request checks remain in force. This is local logic, not a fresh revocation check or evidence of live ingress; suspend/clock behavior beyond the platform's `Instant` contract and live issuer behavior remain unqualified.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-auth/Cargo.toml` and `cargo fmt --manifest-path crates/horizon-central/Cargo.toml`.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 11 passed.
- `cargo clippy --manifest-path crates/horizon-auth/Cargo.toml --all-targets --locked --offline -- -D warnings`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 139 Central library tests passed, 3 ignored, CLI and selected fixtures passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: qualify actual issuer revocation and gateway ingress under authorized lab conditions, and continue Mini identity, isolation and persistent native work without bypassing upstream release gates. Formal acceptance remains 0/11.

## Shared Auth decision monotonic expiry

Canonical parent `b538fe263f6efc6ae6929a25bd3da32848435382`. All decision wrappers produced by the common scoped Auth client now require both their original absolute wall expiry and a conservative monotonic deadline. Monotonic time is sampled before wall time and before health, introspection and authorization calls. A rollback observed during those calls, an unrepresentable deadline, or a deadline reached before the reply fails closed. The deadline prevents a wall rollback between later observations from extending a decision beyond its originally observed remaining lifetime. A deterministic test checks the exact boundary, wall expiry and expired input. This is local lifetime enforcement, not a fresh issuer revocation check; platform suspend behavior follows Rust `Instant` and remains unqualified.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-auth/Cargo.toml`.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 12 passed.
- `cargo clippy --manifest-path crates/horizon-auth/Cargo.toml --all-targets --locked --offline -- -D warnings`.
- `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` — 29 passed.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 139 Central library tests passed, 3 ignored, CLI and selected fixtures passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: test actual issuer policy and revocation with the permitted lab, qualify Mini identity and isolated workers, and continue native recovery without retrying unknown writes or bypassing release gates. Formal acceptance remains 0/11.

## Preserve Auth decision deadline in readiness

Canonical parent `a934ed5a781f8e99529512c01e90d7de977bade2`. Readiness previously converted a checked Auth decision back to its wall expiry and independently recomputed a monotonic cutoff, potentially extending the original decision cutoff if wall time changed between the two steps. The canary now carries the original process-local decision deadline into the supervisor, which uses the earlier of that deadline and its own conservative wall-derived cutoff. The existing installation check rejects an already expired deadline. A deterministic test covers the original deadline winning despite a lower wall observation. This is readiness evidence handling only, not a live revocation check, live service qualification, or a change in authorization.

Commands from repository root after `source /workspace/env`, exit 0:

- `cargo fmt --manifest-path crates/horizon-auth/Cargo.toml` and `cargo fmt --manifest-path crates/horizon-central/Cargo.toml`.
- `cargo test --manifest-path crates/horizon-auth/Cargo.toml --lib --locked --offline` — 12 passed.
- `cargo clippy --manifest-path crates/horizon-auth/Cargo.toml --all-targets --locked --offline -- -D warnings`.
- `AUTH_PACKAGE_BIN= RUST_TEST_THREADS=1 sh scripts/test-central-read.sh --offline-only` — 139 Central library tests passed, 3 ignored, CLI and selected fixtures passed, strict Clippy passed.
- `git diff --check` and `git diff --cached --check`.

Next builder: qualify live issuer policy, revocation and readiness under the permitted lab, and continue Mini identity, worker isolation and native recovery without replaying uncertain writes or bypassing upstream gates. Formal acceptance remains 0/11.
