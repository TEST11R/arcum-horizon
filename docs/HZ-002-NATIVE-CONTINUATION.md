# HZ-002: v3.7 regional advisory and native SSDB schema proof

Central Horizon only. Base commit `b8680bae0482a17fc9d16d4ea4e9ef78be888328` and Git tree `caf200a325f47bb1153e7150a0fd90b2e22fd15c` were verified from the authenticated GitHub connector and reconstructed byte-for-byte. CLI cloning lacked credentials. No live infrastructure was changed.

## Original source to Rust

Original ZIP SHA-256 `773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f`. Rechecked 198 members and 2,743,274 uncompressed bytes, reading each through the ZIP CRC check. No duplicate names, traversal names, symlinks, encrypted members, common credential file names or hits from a limited private-key/token pattern scan. No conventional LICENSE/COPYING/NOTICE filename found. This does not settle licensing, ownership of third-party snippets or comprehensive secret review. No historical runtime was run or copied into the Rust runtime.

| Reference reviewed | How HZ-002 uses it | Still missing |
|---|---|---|
| v3.7 `horizon_service_admission.py`, `horizon_service_intent.py`, `horizon_service_directory.py` | Typed advisory: bind exact scope, nonce, payload digest, catalogue/grant/workflow revisions and worker; recheck region/application identity, operation and protocol, payload quota, current grant, worker and old clock window. | Authenticated session, durable intent and atomic one-use regional admission nonce. The public Rust function is a local policy kernel, not trusted input or a service endpoint. |
| Arcum `684ef401`, NDM README and Socket Manager adapter contract; Provider README | Preserve catalogue versus authority, separate node evidence and lifecycle from service metadata. No registration grants activation. | Actual NDM read/provenance and adapter/provider lifecycle ports. |
| Arcum Auth `92272950`, README and `crates/arcum-store/Cargo.toml` | Auth remains owner of identity, revocation and scoped grants. The advisory expects current application and region identities, it does not verify tokens or issue credentials. | Real service composition and denial tests; Auth's standalone air-gap fallback must not be used by Central. Auth client stays at its existing `9ea2d177` pin. |
| Arcum Sentinel `06ade2e5`, `crates/sentinel-store/src/lib.rs` and `scripts/ssdb-deny.sh` | Separate native store and independent evidence pattern; disposable two-RACK denial fixture, not a shared credential or telemetry grant. | Actual signed monitoring evidence, verifier ownership and denial/freshness integration. |
| SSDB-GRID `c79369139058319d808599322df94fa7bd1aa439`, official `libssdb` client | Build separate engine and client; provision two private RACKs and typed tables; duplicate/invalid label denial. Tested client pin uses zeroize 1.8.2; no cross-workspace override. | Live persistence/stale update/restart/cross-RACK test; production read+write service boundary and recovery. |

The candidate ships no public listener, SQL, fallback store, route ticket, engine linkage, or copied legacy protocol. No Mini Horizon or Terminal V4 development; the existing local SSDB reference material and crate cache were used as inputs only, and canonical engine/client inputs were verified against GitHub.

## Reproduce

- Core: `sh scripts/build-local.sh`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`.
- Official SSDB engine: in the verified SSDB snapshot, `cargo build --locked --offline -p ssdb-reception --bin ssdb`. This environment's built debug binary SHA-256: `1a0cff751677bf4f4d7f327df61b9ff68dd2bc834105265b6de5e415b1187a1f`.
- Set `SSDB_SOURCE` to the verified canonical SSDB workspace, `SSDB_BIN` to its separately built engine, and `SSDB_PACKAGE_SHA256` to the independently verified lowercase SHA-256 of those executable bytes. Run `sh scripts/test-ssdb-catalogue.sh --schema-only` for provisioning actual SSDB storage, or omit the flag for a disposable live run. The runner checks the canonical client input blobs. The fixture uses fictional records and fresh app enrollments, never copies real data and does not retry writes with uncertain outcomes. The full test is designed to check exact reads, stale write rejection, process restart and cross-RACK denial.

Core baseline: 11/11 passed. HZ-002: 18/18 passed, build/format/Clippy pass. Native schema: exit 0. Full native: exit 1 because the environment denies AF_UNIX sockets, also reproduced independently with a minimal socket check. The escalated local retry did not change the result. No native read/write result is claimed. No Auth or Sentinel process verification, ANP, deployment or release. H01–H11 remain open.

[Actual action and test results](../checkpoints/evidence/HZ-002/results.tsv).

## Worker-policy refusal is not a rejected identity (HZ-066)

The v3.7 regional preflight records a negative worker-policy decision only
after checking the current identity, time, service and exact grant. The Rust
`evaluate_policy` returns `Err(WorkerNotReady)` only when those checks and the
exact worker/workflow binding passed, but the worker was explicitly not
ready. Missing, stale or changed bindings remain errors on their own
terms. Existing `evaluate` callers retain the previous `WorkerChanged`
result for a not-ready worker.

This is only an offline policy distinction. Neither function authenticates
its inputs, consumes an admission nonce, persists the decision, or issues
an executable operation or route. Do not connect it to a live path until a
trusted producer supplies the complete authoritative snapshot and the native
same-policy nonce fence verifies the exact decision.

## Regional snapshot sources (HZ-067)

| Policy input | Available source | What it does not establish |
|---|---|---|
| App and regional session keys | Arcum Auth owns session, audience and revocation checks. Horizon's catalogue authorization is scoped to catalogue actions. | A successful catalogue read is not a regional admission session; do not substitute the presented key for a current key from trusted context. |
| Retained intent | `horizon_store::intent::Intents` binds the installed private table, application namespace and exact intent nonce. | The row is historical and cannot vouch for a current grant. |
| Service and placement | Native catalogue revision and exact operation selection; the zone registry reserves unique Zero and Mini identities and exposes a business revision. | Neither catalogue nor placement confirms request authority, current health or caller identity. |
| Grant, workflow and worker | The policy kernel checks the exact grant/workflow revisions and bound worker. Evidence verification is separate. | No complete authoritative producer currently supplies these jointly at the policy stamp. Several individually successful reads cannot be treated as an atomic cross-table snapshot. |

Native intent and zone operations now use the same request-ID checks as the
regional nonce store: no zero IDs and no reuse of a locate ID for its read.
These checks run before submission and do not change durable record keys,
schema, eligibility or replay policy.
