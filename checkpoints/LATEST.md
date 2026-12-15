# HZ-001 — 2026-12-15

First actual native Rust migration source committed. See [HZ-001 migration](../docs/HZ-001-RUST-MIGRATION.md), [previous checkpoint](HZ-000.md). 0/11 acceptance gates closed.

Implemented dependency-free core contracts: Arcum/Sentinel catalogue families and five legacy ranks, draft zone/app/service registries and revision guards, twelve-stage fail-closed advisory trace. 11 Rust unit tests authored, 0 run. No runtime service or durable SSDB integration yet. Cargo.lock authored, unverified by Cargo. Local sandbox and connected srv-23447 have no accessible Rust toolchain; srv-23447 /mnt/arcum-lab empty, read-only to connected identity, backed by system disk /dev/vda1. No host installation or deployment. No source uploaded to server. Build blocked, not passed.

All HZ-000 blockers remain except archive availability, now resolved. Legacy reference ZIP and existing upstreams untouched.

## Next builder prompt

Synchronize main; read AGENTS.md, REFERENCE-GUIDE.md, V37-SOURCE-INVENTORY.md and HZ-001-RUST-MIGRATION.md. Locate an authorized writable non-system app workspace and existing Rust toolchain; run sh scripts/build-local.sh and fix actual compile/test failures. Record results. Complete H01 compatibility and detailed source mapping, then H02 real libssdb scoped persistence and native service/worker/zone registry with restart and denial tests. No draft memory registry as authority. Integrate actual Auth/Sentinel rather than duplicating engines. Preserve Mini/Terminal work, all ANP/ZERO gates and optional Cloudflare boundary. Bulk mode, no unnecessary features, no GitHub Actions, no host installation, no unsupported PASS claims. Append the next builder prompt and evidence.
