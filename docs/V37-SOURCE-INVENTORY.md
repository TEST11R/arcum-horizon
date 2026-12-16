# Original Horizon v3.7 — source recovery and Rust migration inventory

## Provenance and verification

Owner uploaded [arcum-horizon-v37-source.zip](https://github.com/TEST11R/arcum-horizon/blob/1612ab9d4cac827719e53b0dc59e89467a16147e/arcum-horizon-v37-source.zip). Commit: 1612ab9d4cac827719e53b0dc59e89467a16147e; Git blob: 6129511b82d15f92d53a70438f3fe5bfdf18a82c; SHA-256: 773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f. Size: 1,247,197 bytes; 198 members; 2,743,274 uncompressed bytes. Retrieved actual base64 archive bytes through authenticated GitHub connector; parsed ZIP central directory, decoded stored/deflated members in memory, checked all 198 member CRC32 values and lengths. SHA-256 implementation checked against standard abc vector. No duplicate member names, encrypted entries, apparent absolute/traversal names or Unix symlinks found in central-directory scan; no common .env, .pem, .key, .p12, .sqlite or .db filename matches. This is not a comprehensive secret/license or archive-extraction security audit. Nothing from archive was executed, installed or deployed.

Inventory: 103 Python, 55 Markdown, 10 JavaScript, 9 Mermaid, 8 CSS, 6 HTML, 2 JSON, 2 PNG, 1 TXT, 1 BAT and 1 SH. No Rust files or Cargo manifest. 47 Python files in tests directories, not 47 test cases or executed tests. requirements.txt specifies cryptography>=42,<48. Historical runtime uses SQLite, not SSDB. Treat as behavior and interface reference only, never a production legacy backend.

## Important original semantics

arcum-workers-v9/MANIFEST.json identifies Arcum Workers Catalogue 0.9.0, experimental private-network lab. Its README defines five historical ranks: **Passenger, Passenger+, Cargo, Action, Custom**. Rank is workload eligibility only, not authority. Preserve capability, app scope, approved worker, fresh heartbeat, exact live lease and identity checks. Keep these ranks distinct from Arcum vs Sentinel catalogue families and from actual worker instances. Original demo operations echo, sha256 and describe are bounded lab operations, not general remote execution.

The archive contains 66 entries in arcum-workers-v9/research/adapters.json (screening catalogue). Do not conflate these with operational workers or automatically merge with the separately preserved router-manager research catalogue; compare each entry and provenance before any import.

README_HORIZON_V37.md identifies the implemented historical control path: Local App Router -> Central App Router -> Horizon service policy -> saved exact intent -> Regional Router preflight -> Horizon fresh validation -> REGIONAL_POLICY_ELIGIBLE_ADVISORY. The region has its own authenticated session; intent binds app key, region, worker class/id, workflow revision and payload digest; 45-second TTL and one-use query nonce. Legacy incomplete records rejected. No remote service payload forwarded or executed. Canonical ANP stream and protected destination are blocked; AGP disabled. Original private mesh demo is not a qualified general overlay or sender-to-destination confidentiality against Manager. Do not port obsolete experimental crypto/wire protocols as a second canonical ANP implementation.

## Migration work map

Paths relative to arcum-horizon-v37/; suggested Rust ownership, not implemented crate names or acceptance claims.

| Actual source | Behavior to preserve | Target work |
|---|---|---|
| arcum-workers-v9/server.py, runtime.py | workers, applications, leases, audit, signed nonces, bounded jobs | H02/H03/H07 registry and workforce, official libssdb, Auth |
| arcum-workers-v9/router_registry.py, regional_control.py | app/region registry, grants, workflows and revisions, heartbeat, worker bindings | H02/H08 zone and service registry, canonical AMF |
| arcum-workers-v9/route_worker_jobs.py, route_worker_agent.py, worker_agent.py | job eligibility, cancellation, worker delivery and receipts | H07/H10 native worker lifecycle and destination enforcement |
| arcum-workers-v9/horizon_authority.py, horizon_pipeline.py, arcum_horizon/logic.py, horizon_fabric.py | trusted registry preview, ordered decision gates, advisory plan | H05/H06 Rust policy orchestration, not standalone protocol |
| arcum-workers-v9/horizon_service_directory.py | signed service catalogue, revision checks | H02/H06 app-owned MCP/HTTP/custom federation |
| arcum-workers-v9/horizon_service_intent.py, horizon_service_admission.py | exact operation grant, retained intent, regional revalidation and replay prevention | H03/H05/H06/H09 typed SSDB records and fresh destination authority |
| arcum-workers-v9/horizon_telemetry.py, horizon_probe_evidence.py, horizon_active_probe.py | signed telemetry, operator provenance and independent evidence | H04 Sentinel integration; signatures alone do not prove measurements |
| arcum-workers-v9/route_sessions.py, mesh_control.py, mesh_node.py, app_anp.py, regional_data.py | ticket/revocation semantics and experimental control references | H06/H09 reuse canonical ANP, no experimental production wire |
| sdk-extension/arcum_app_router/service_*.py, app-router-sdk/ | local HTTP/MCP/custom adapters, catalogue validation, client verification | H06/H08/H10 native zonal Mini integration |
| arcum-workers-v9/public/, root UI assets | operator views and historical workflow/catalogue UX | H11 preserve useful UI; Rust backend |
| arcum-workers-v9/tests/, tests/, sdk-extension/tests/, app-router-sdk/tests/ | historical adversarial and functional regression cases | Translate meaningful behavior to Rust tests; no claim of historical or new test pass |

Actual legacy SQL table names identified in selected files include workers, applications, leases, audit, jobs, signed_nonces, rm_apps, rm_regions, rm_challenges, rm_workflows, rm_workflow_revisions, rm_events, rm_grants, rm_route_intents, rm_region_challenges, rm_worker_bindings, rm_route_jobs, rm_data_sessions, rm_signed_route_packets, rm_service_catalogues, rm_service_operation_grants, rm_service_operation_intents, rm_service_region_preflights, horizon_worker_telemetry and horizon_operator_claims. These are reference record semantics, not permission to deploy SQL; validate exact native mapping, capacity, atomicity and independent ownership with libssdb before implementing.

Historical archive README reports 15 focused v3.7 cases (actual regional TLS control, replay, revoked/reissued grants, app suspension, legacy rows, expiry and offline worker). Test source is present. No historical tests or native tests executed here.

H01 archive availability and initial inventory are now addressed. Full per-module behavior mapping, license/secret review, native dependency compatibility and actual local source verification remain open. H01 is not qualified; do not close any milestone on this inventory alone.

### Regional intent validation (HZ-058)

The Rust kernel and its native codecs now share exact tenant and binding
checks for recorded intents and nonce receipts. As a native hardening rule,
all-zero placeholder IDs and keys or missing timestamps are invalid, not
accepted legacy values. The composed codec regression uses the original
45-second cutoff and shows that a decoded row does not outlive revocation
or a rotated application key. This is local proof of predicates only; the
native runtime and origin of its current snapshots remain unqualified.

## Reproducible local review

[The member inventory](v37-inventory.tsv) lists every archive-relative path,
uncompressed size, SHA-256 digest, review target, static findings and
top-level Python classes and functions. A review target identifies where
to check compatibility. It does not indicate that behavior has been ported.
The test and browser references retain their original paths. The historical
transport, SQL stores, demo launchers and cryptography remain reference only.

Run `python3 scripts/fixtures/v37_inventory.py` at the repository root.
The offline review fixture checks the exact archive before parsing, reads
each member through its CRC check in memory and compares the generated
inventory byte for byte. It also rejects truncation and a same-size edit.
It never extracts, imports or runs archived code. Use `--print` to inspect
the generated TSV without replacing the checked-in evidence.

### Review findings

* All 198 members matched the pinned input. All 103 Python members parsed.
* The two notice matches in `arcum-workers-v9/public/horizon.html` are
  a CSS class and a research attribution. No dedicated license file or
  explicit license grant was identified by these checks. Owner provenance
  alone does not establish rights to redistribute third-party content.
  Review the research sources, assets and native dependencies separately.
* The seven literal findings are test token expressions in the worker
  test suite. Each constructs a fixture value using repeated characters.
  No matching private key header or supported token format was detected.
  The scan covers specific patterns only. It cannot exclude encoded,
  split, unusual or unrecognized credentials. No matched values are stored.
* H01 remains open for dependency and license review, compatibility tests
  and behavior-level verification against the referenced modules.

## Archive licensing metadata screening

The exact owner archive was screened locally by examining ZIP member names and searching member bytes for common licensing markers. The archive SHA-256 was `773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f`. All 198 file members passed CRC checks. No file name matched LICENSE, LICENCE, COPYING or NOTICE, including common extensions. A search for SPDX identifiers, copyright, rights-reserved and common MIT, Apache and GPL license labels found one member, `arcum-horizon-v37/arcum-workers-v9/public/horizon.html`. Inspection found `copyright` in CSS class names and markup. It did not identify a license grant.

This screening does not establish the license or ownership of the archive, its embedded material, or upstream dependencies. It is not a legal review or a secret scan. Owner provenance and rights clarification, individual dependency license review and behavioral compatibility remain open before H01 acceptance. No archive code was executed.

### Limited secret-pattern screening

A local byte-pattern scan of every non-directory archive member found zero files matching PEM or OpenSSH private-key headers, AWS access-key ID patterns, GitHub classic-style token prefixes, or selected literal credential assignments. The scan did not print file contents. These four patterns are incomplete and cannot establish that the archive contains no credentials. Encoded, split, differently named, dynamically constructed and other provider secrets were outside this screening. Broader secret review remains open.

### Workforce dependency license metadata

`cargo metadata --manifest-path crates/horizon-workforce/Cargo.toml --locked --offline --format-version 1` reported 136 packages in the resolved metadata, including platform-specific dependencies. Five package manifests had neither a `license` nor a `license_file` field: local `horizon-auth`, `horizon-core`, `horizon-store` and `horizon-workforce`, and `libssdb` from GRID `c79369139058319d808599322df94fa7bd1aa439`. An exact root-tree name check found `LICENSE` in pinned Mini `2366bee760597e47dd683b11d387522b5d18d7a5`, and no LICENSE, COPYING or NOTICE-prefixed root entry in the inspected GRID or Horizon trees. This is metadata and root-name evidence only. It does not establish license absence in subdirectories, legal rights, the set shipped on a given platform, or license compatibility. Owner and dependency license review remains open.

The pinned Mini root `LICENSE` states that original Mini source is Apache-2.0 and that upstream repositories retain their own licenses. Its `SOURCE-PROVENANCE.md` explicitly distinguishes those upstreams. The pinned GRID `libssdb/Cargo.toml` does not declare `license` or `license-file`. A case-insensitive tree name search for LICENSE, LICENCE, COPYING or NOTICE with extensions found `crates/ssdb-storage/src/logical/notice.rs`, a source module name, and no other matching path. These observations do not establish permission or terms for GRID or Central. They do not replace an owner and dependency license review.

### Research-reference reconciliation

The archive and Central's imported research list contain the same 66 exact
IDs with matching names, declared repository/URL, license labels, safety
labels, methods and reference-only status. Both remain disabled and
unverified. Group labels differ for 63 entries; the archive additionally
has descriptive prose that the canonical list does not preserve verbatim.
The offline verifier compares screening fields and refuses activated,
verified, duplicated, renamed-repository or operational rows. It does not
merge the catalogues, verify license claims, or qualify an adapter.
