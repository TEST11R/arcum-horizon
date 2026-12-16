# Mandatory source reference and Rust migration guide

Owner direction (2026-12-15): implement the integrated Arcum Horizon runtime in Rust. Reuse SSDB-GRID, existing Arcum functionality, the original Horizon v3.7 source archive, Arcum Sentinel, Arcum Auth and canonical Mini Horizon/ANP/AMF. Do not start a parallel replacement platform. Read this guide before H01/H02 and preserve provenance throughout implementation.

## Source map — immutable references

The pinned commits are recorded in [upstreams.tsv](../pipeline/upstreams.tsv). These are inspected reference revisions, not a single compatible Cargo dependency lock. Read exact source at those revisions; inspect upstream changes separately before changing pins.

| Source | Actual reference paths | Required contribution / status |
|---|---|---|
| [SSDB-GRID](https://github.com/TEST11R/ssdb-grid/tree/c79369139058319d808599322df94fa7bd1aa439) | libssdb/Cargo.toml and canonical client/engine contracts | Sole authoritative Horizon persistence; separate engine process, official Rust client, scoped identities. Reference head is not a consumer upgrade. |
| [Arcum](https://github.com/TEST11R/arcum/tree/684ef401dbde2e6e10255187ad55cbd224dc9ef0) | ndm/README.md; socket-manager/docs/ADAPTER-CONTRACT.md; socket-manager/src/service.ts; connector/app.py; arcum-provider/README.md; node-manager/README.md; control-plane-a/README.md | Port existing node/provider/adapter/worker and lifecycle contracts to Rust. Legacy source includes TypeScript, Python, Go, PHP and SQL; not a production dependency. Some source distributions are archived; inspect before claiming parity. Preserve Vault/DBFE authority. |
| Horizon full v3.7 archive | [arcum-horizon-v37-source.zip](../arcum-horizon-v37-source.zip), [verified inventory](V37-SOURCE-INVENTORY.md) | OWNER SOURCE AVAILABLE: bytes retrieved and hashed; 198 members decoded and CRC-checked; selected source inspected. Full migration and license/secret review pending. |
| [Horizon Router Manager](https://github.com/TEST11R/arcum-router-manager/tree/fe6912026e7d4b1e0e60bb632daa9f64dfe70379) | docs/HORIZON_LOGICAL_PIPELINE_V31.md; docs/architecture/HORIZON_REGION_SERVICE_PREFLIGHT_V37.md; adapters/catalogue.json; arcum_horizon/logic.py | Historical gate semantics, worker/service intent, evidence and regional preflight. Git tree is partial reference, not the full v3.7 runtime. Preserve advisory versus authority. Exact 66 research entries already imported disabled. |
| [App Router library](https://github.com/TEST11R/arcum-app-router-lib/tree/606f2d2de508449d48296000a0614ee970e9462b) | README.md; docs/LOCAL_APP_ROUTER_BIDIRECTIONAL.md | Reference local/central and direct peer control; do not ship Python/PHP runtime or experimental peer-control as canonical ANP. |
| [Sentinel](https://github.com/TEST11R/arcum-sentinel/tree/06ade2e5d9b0849c5ca97ff6c8591ce2f6c27db4) | Cargo.toml; crates/sentinel-store/Cargo.toml; checkpoints/LATEST.md | Reuse native workspace: collectors, health, cache, analytics, verification, metering, anomaly, anti-cheat, retention, alerts, fanout, backoff, tenant, quotas and certificates. Catalogue is a distinct Sentinel family. Central engine plus authorized edge workers. Checkpoint 011, 0/13 gates closed. |
| [Auth](https://github.com/TEST11R/arcum-auth/tree/92272950898602ae463ea1f7c25468e409ca6694) | crates/arcum-core; crates/arcum-store/Cargo.toml; crates/arcum-http | Reuse native identity and authorization service with isolated custody; do not recreate identity authority. Require live SSDB for integrated production mode; upstream test/air-gap fallback is not permitted in production Horizon. |
| [Mini Horizon](https://github.com/TEST11R/mini-horizon/tree/2366bee760597e47dd683b11d387522b5d18d7a5) | Cargo.toml; crates/mh-ssdb/Cargo.toml; checkpoints/LATEST.md | Reuse one zonal Rust runtime, service discovery, session/relay and local workforce contracts. CP-012 remains laboratory. |
| [ANP build](https://github.com/TEST11R/arcum-protocol-build/tree/55ee28ca5fd86043597c435e3f8d1b4ceb2bfdf7) and [ANP spec](https://github.com/TEST11R/arcum-protocol/tree/cb944256e42d8b7bbb2f1f740d6b6414ec69a5f8) | canonical workspace/specification | Reuse protocol and transport only under reviewed release gates; no second protocol. |
| [AMF](https://github.com/TEST11R/arcum-amf/tree/a71d5aa57d01c752aba6074050e9cb1c13415643) | crates/amf-storage/Cargo.toml; vendor/libssdb; AMF workspace | Reuse workflow planning, execution and guard semantics. Do not make a second workflow engine. |
| [Terminal V4](https://github.com/TEST11R/arcum-terminal-v4/tree/70a7a694bddbb1bd00385a1a461514dfe8a1ebf4) and [Zero](https://github.com/TEST11R/arcum-zero/tree/8a64fd0e32a9c4b662737024da987b9be4aecc66) | checkpoints; Terminal SSDB-GRID-REV | Application and protected execution boundaries; independent release gates. Not imported or rewritten here. |

## Required v3.7 archive review

The owner has supplied the original ZIP in this repository. The verified digest and initial inventory are in [V37-SOURCE-INVENTORY.md](V37-SOURCE-INVENTORY.md). Use the pinned archive in a fresh authorized local lab; verify digest and safe extraction before any code review or build. Identify languages, files, dependency lock, tests, actual runtime catalogue, router/control APIs, persisted record semantics, worker profiles, policy states and provenance. Exclude credentials, generated private keys, certificates containing private keys, runtime databases and live state from source imports. Record source-to-Rust mapping and tests for each behavior. Do not require production to run historical Python or SQL. If the historical research PDF (Arcum GitHub Transport AI Security Adaptation Research 2026, 18 November 2026) is recovered, inspect the original before claiming page-specific requirements; only the derived catalogue and logical pipeline have been inspected here. Archive availability is resolved; H01 stays open until remaining source mapping, license/secret review and compatibility evidence are complete.

## Rust-only runtime rule

All newly implemented Horizon-owned executable services, central and zonal router/gateway logic, registries, catalogue/worker management, native workers, adapters, security/authorization integration, SSDB persistence, MCP orchestration and AMF/ANP composition must be native Rust. Legacy Python/Go/TypeScript/PHP/SQL source is a behavioral reference, never a mandatory runtime sidecar or authoritative store. Shell may be used for local build/test/packaging; Markdown/JSON/HTML/CSS are documentation/data/UI assets, not alternate backend engines. This does not require rewriting external provider software (e.g. Cloudflare) or independently owned applications such as SellxBuy; reviewed upstream native dependencies may contain C/assembly (e.g. aws-lc), disclosed separately. If an exception to first-party Rust runtime is needed, seek owner approval, do not silently introduce it. Keep upstream Auth, Sentinel and canonical engine processes separately isolated under the single central product rather than merging their signing custody.

## Compatibility and data migration

Observed facts: Auth store pins SSDB commit 9ea2d177fe7bde688ddfee88789c6555005ae4fd; Terminal pin c2715349e4b3fdcfb517e6e86fd7510bdac91742; Sentinel uses third_party/libssdb; Mini uses amf-storage which uses vendor/libssdb. The SSDB reference HEAD client feature pins zeroize =1.8.2; ANP build workspace pins =1.9.1. No blind shared dependency upgrade, patch, duplicate crypto engine or weakened release gate. Compare exact pinned/vendored revisions and test isolated processes first. Reconcile storage schema mapping from legacy SQL data into typed native scoped records using official libssdb. No SQL, SQLite, PostgreSQL, Redis, hidden file-rack fallback or alternate authoritative persistence for Horizon production. Unknown commit outcomes must reconcile without replay. Never migrate live data without separate approved procedure and validation.

## Preserve behavior and verify

For each source module, identify owner, exact commit/archive hash and path, original behavior, target Rust crate/module, compatible schema/authority, positive/negative tests and status. Preserve existing node provenance and traffic counters, adapter state dimensions, reciprocal pairing, read-only connector.health and system.inventory capability contracts, provider Router Worker, all twelve historical logical decision stages and Sentinel evidence isolation. Registration is not authorization or activation. Research entries stay disabled. Only tested operational definitions may become assignable with exact scoped grants. Use [application federation](APPLICATION-SERVICE-FEDERATION.md) and [public gateway](PUBLIC-GATEWAY.md) contracts for new integration boundaries. No qualification based on documentation alone.

### Offline libssdb proof inputs

Central, catalogue, and Sentinel verifier runners stage only the four exact
`c793691` client files they build or embed. They verify each staged file's
SHA-256 before Cargo uses it. The catalogue runner additionally checks the
canonical lockfile before using it as the initial resolution input. The
separate Central lock is still used for Central tests. The runners do not
load a build script or Cargo configuration from the supplied SSDB checkout.
Use `SSDB_SOURCE=/path/to/pinned/source sh scripts/test-libssdb-inputs.sh`
to verify the staging boundary without an engine or listener.

The Sentinel proof runner also builds its three upstream leaf crates from
a verified private copy of the exact `06ade2e` crate and workspace
inputs. The local reduced workspace retains the checked package metadata
without trying to build the rest of upstream. Use
`SENTINEL_SOURCE=/path/to/pinned/source sh scripts/test-sentinel-inputs.sh`
to check the boundary. This pins the upstream source inputs, not a full
standalone Sentinel release or live native-store run.

Before executing the official SSDB CLI, the catalogue proof runner verifies
a private copy against the separately supplied SHA-256. A changing source
pathname cannot substitute a different executable after that check.
--schema-only remains an offline schema and restore exercise, not live
catalogue qualification.
