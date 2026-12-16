# H08 — Active SSDB placement checks for workforce accounting

Base: Codex `15e91d09faa9c3ee6015a5d7c46bd87c843dd7df`, tree
`6673d30191d24c8a0ba8b0381f1bc3815de740db`.
Canonical branch independently verified at
`de9031b67cc11db9ee6a5a80e12b6c2d4e13b733`; neither builder's branch was merged.

Central's private SSDB zone registry now reads the exact tenant/zone,
Zero and Mini placement after scoped Auth and before using workforce
state for preview, heartbeat or assignment. A second read compares the
same active native row and revision. Read IDs are distinct from one
another and from the operation IDs. No successful write receipt is
released if that second read fails or placement has changed; use the
existing fresh read-only receipt path after a `MutationUnknown`. Revoke
remains separately authorized even after zone retirement.

These are read fences across separate native tables, not one
cross-table transaction, worker identity custody, or live connectivity.
No worker execution, listeners, deployment or acceptance closure.

## Evidence

Against a disposable proof workspace, exact Mini source
`2366bee760597e47dd683b11d387522b5d18d7a5` was checked against Git blob
IDs and official libssdb `c79369139058319d808599322df94fa7bd1aa439` was
staged with the in-tree hash checks. Only the proof copy of the
manifests and lockfile substituted those staged path dependencies;
public dependency versions and checksums stayed locked. Rust 1.89.0.

From the proof workspace root:

| Command | Exit | Result |
|---|---:|---|
| `cargo fetch --locked --manifest-path crates/horizon-workforce/Cargo.toml` | 0 | Registered public packages only |
| Initial `cargo clippy --locked --offline --all-targets --manifest-path crates/horizon-workforce/Cargo.toml -- -D warnings` | 101 | Assignment signature exceeded seven arguments; introduced typed assignment input |
| `cargo test --locked --offline --manifest-path crates/horizon-workforce/Cargo.toml` | 0 | 14 passed, including Mini replacement/retired placement, duplicate IDs and unknown-outcome policy |
| `cargo clippy --locked --offline --all-targets --manifest-path crates/horizon-workforce/Cargo.toml -- -D warnings` | 0 | Strict lint passed |

## Continuation

Review this branch separately from Dot's managed-lifecycle line. Before
combining the lines, test the merged tree. The H08 live signed database
exchange and native cross-table fencing/worker isolation remain unqualified.
Do not replay uncertain writes, run GitHub Actions, or deploy.
