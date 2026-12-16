# Combined Central Horizon sandbox candidate

- Canonical lifecycle parent: `de9031b67cc11db9ee6a5a80e12b6c2d4e13b733`.
- H08/workforce parent: `3efc08f49212a56fce3e357ea25dc2b778361a3c` (based on the Codex checkpoint `15e91d09faa9c3ee6015a5d7c46bd87c843dd7df`).
- Common base: `16e16ad9ff0706c074915376f065c7f34eeac548`.
- Combined code tree before this evidence and checkpoint edit: `27191d164d8f655301ffadef277e957bac2e5f8c`.
- Only the moving checkpoint index overlapped; all implementation files from both parents are retained. No existing branch was changed.

## Commands and results

Rust 1.89.0 in the authorized sandbox; pinned SSDB `c793691` and Mini `2366bee`. The workforce proof copy uses Git-blob-verified Mini files and the in-tree libssdb staging runner, changing only temporary dependency paths and their source metadata.

| Command | Exit | Result |
|---|---:|---|
| `sh scripts/build-local.sh` | 0 | 40 core checks |
| `cargo test --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline` (proof copy) | 0 | 14 workforce tests |
| `cargo clippy --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --all-targets -- -D warnings` (proof copy) | 0 | Strict workforce lint |
| `sh scripts/test-ssdb-catalogue.sh --schema-only` | 0 | 68 storage/policy tests; actual pinned CLI accepted valid recovery and rejected stale, foreign, and damaged backups offline |
| `sh scripts/test-central-read.sh --offline-only` | 0 | 89 library, 1 CLI, 3 optional pinned package fixtures; strict lint |
| `cargo test --manifest-path crates/horizon-auth/Cargo.toml --locked --offline --lib` | 0 | 8 Auth tests after fetching the missing public lockfile dependency; first offline attempt exited 101 before building |

No Linux services or TLS fixtures were started for this pass; disposable non-service unit fixtures are not live transport evidence. The separate GRID transaction recovery lane was not rerun in this workspace. Formal acceptance remains **0/11**. Signed startup and recovery, the live ANP/AMF and worker workflow, and signed installation/upgrade/rollback are unqualified.
