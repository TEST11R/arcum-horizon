# Arcum Horizon

Global control plane for independent Zero OS zones. One Mini Horizon runtime per zone (EU-1, EU-2, US-1, US-2 are examples). Central Horizon manages discovery, authorized routing/relay and external exit, central Auth, Sentinel, and two workforce catalogue families (Arcum and Sentinel). Direct zone-to-zone communication is allowed only under current exact authority.

This repository is the Rust-native integration line, not a release or a replacement for existing upstream development. No production activation or qualification is claimed.

Start with [AGENTS.md](AGENTS.md), [START-HERE.md](START-HERE.md), and [current checkpoint](checkpoints/LATEST.md). Local-first only: no GitHub Actions, hosted CI, automatic deployment or host installation. Preserve Vault/DBFE ownership and existing upstream pins until reviewed.

## Integration contracts

- [Application service federation](docs/APPLICATION-SERVICE-FEDERATION.md): application-owned MCP/HTTP services, dynamic discovery, master/zonal responsibilities and destination authority.
- [Public gateway](docs/PUBLIC-GATEWAY.md): application domains, optional Cloudflare ingress, regional HTTP routing and separate private MCP/ANP/egress boundaries.

- [Mandatory source reference and Rust migration guide](docs/REFERENCE-GUIDE.md): SSDB-GRID, original Arcum, required Horizon v3.7 archive, Sentinel, Auth and native upstreams; no legacy runtime dependencies.

## Native Rust migration

HZ-001 adds the first source-only contract workspace. See [migration evidence](docs/HZ-001-RUST-MIGRATION.md). HZ-002 verifies the core build and adds a v3.7 regional advisory kernel and a native SSDB schema proof. See [implementation and actual results](docs/HZ-002-NATIVE-CONTINUATION.md). Run `sh scripts/build-local.sh` in the authorized local lab with an existing toolchain. No runtime qualification or deployment yet.

HZ-003 adds a revision-fenced service catalogue store behind the official libssdb client, tested in an isolated native compatibility slice. See [HZ-003](checkpoints/HZ-003.md) for evidence and the remaining live checks.

HZ-004 validates scoped, signed observations through the canonical Sentinel verifier. See [HZ-004](checkpoints/HZ-004.md); this is not a deployed Sentinel service or routing authority.

HZ-005 adds an exact-scope Arcum Auth catalogue-read client. See [HZ-005](checkpoints/HZ-005.md) for TLS fixture evidence and remaining real-service acceptance.
