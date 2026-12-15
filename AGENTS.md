# Permanent builder rules

Read START-HERE.md, checkpoints/LATEST.md, docs/REFERENCE-GUIDE.md, docs/ARCHITECTURE.md, docs/APPLICATION-SERVICE-FEDERATION.md, docs/PUBLIC-GATEWAY.md, and pipeline/milestones.json before editing. Synchronize HEAD; inspect actual source and preserve parallel builder work. Use bulk batches of related functional changes, not speculative features or redundant rewrites.

- Native Rust integration; reuse canonical ANP, AMF, Auth, Sentinel, Mini Horizon, official libssdb. Keep independently scoped services and signing custody. No engine crate linkage, new authoritative SQL stores or silent persistence fallback.
- One logical global control plane; one Mini Horizon per independent Zero OS zone, shared by its applications. No universal admin password, unscoped grants or implicit permission from discovery, catalogue, route or membership.
- GitHub is source/evidence only. Local-first builds/tests on authorized app workspace or lab; no GitHub Actions, hosted CI, hooks, auto deployment or host installations. Do not change firewall, OS packages, live services or production data without explicit authorization. No secrets in Git.
- Existing upstreams stay independently developed; pin exact immutable sources. Preserve Vault/DBFE ownership. Do not force-align libssdb or zeroize versions without review and tests.
- Historical research entries are disabled; catalogue definitions are not worker instances or grants. No ANP transport or ZERO execution until their upstream release gates pass. Unknown outcomes remain unknown; never auto-replay mutations.
- Record exact source hashes, commands, actual exit codes, failed runs, evidence and remaining blockers. No acceptance gate closes without its positive and negative tests. Update checkpoints/LATEST.md and append a next-builder continuation prompt at every batch. Never call untested code qualified or deployed.

- Application MCP/HTTP services remain application-owned and dynamically registered; public HTTP publication is separate from private MCP, ANP, workers and egress. No hardcoded app names, implicit public exposure, arbitrary upstream forwarding or unauthorized domain/provider changes. Follow the explicit H05/H06/H10 acceptance contracts.

- Owner Rust-only runtime rule: all new Horizon-owned executable central/zonal components and native workers are Rust; legacy code and the required v3.7 ZIP are behavioral references, not runtime sidecars. Use the mandatory REFERENCE-GUIDE.md; no alternative authoritative storage or unapproved runtime exceptions. External applications/providers and reviewed native library dependencies remain separate boundaries.
