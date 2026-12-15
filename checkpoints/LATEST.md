# HZ-000 — 2026-12-15

Repository initialization and pipeline definition. No runtime integration, installation, worker allocation, or production qualification. 0/11 acceptance milestones closed.

Observed twelve upstream branch revisions through GitHub; these are audit references, not a single shared Cargo lock. Preserved historical research catalogue (66 disabled, unverified entries) at its original blob revision. Architecture and builder rules recorded; read-only local checkout preflight authored but not executed in an Arcum lab in this checkpoint.

## Open blockers

- Historical full v3.7 archive now present; initial inventory and CRC/SHA-256 verified. Remaining H01 source behavior, licensing/secret review and native compatibility work is open. See docs/V37-SOURCE-INVENTORY.md.
- Mini CP-012: ANP_READY false, transport not linked due to zeroize conflict, ZERO closed, section 17 false, SSDB torn-page gate open.
- Terminal V4: lab deployment/fixtures are not remote production qualification; do not rewrite existing functionality.
- Sentinel checkpoint 011: 0/13 mandatory gates closed; preserve evidence and qualification scope.
- Auth production integration and service signer custody unverified.
- SSDB branch HEAD is a reference only; preserve each consumer's existing exact engine pin. No resolution by fiat.
- No Rust/Cargo available in the current chat sandbox; no native compile or test claimed. No authorized Horizon lab path selected.

## Local preflight fixture evidence

The exact committed script blob `cb50ae0872e5296380bcaad7c0b192bc093c6919` was reconstructed in the chat sandbox, matched by `git hash-object`, and passed `sh -n`. Six disposable local Git fixtures returned the expected exit codes: matching clean checkout 0; dirty checkout 1; incorrect revision 1; missing checkout 1; symlink checkout 1; relative checkout root 2. The original research catalogue blob also matches the imported blob `30513c4c1cc6f5f3e7d51040d7187b7e846abd46`. This validates the preflight utility and source preservation only. Real pinned checkouts, native builds, integration tests and the authorized Arcum lab remain unverified. No milestone closes.

## HZ-000 architecture addendum — 2026-12-15

Recorded application-owned MCP/HTTP service federation and public domain ingress architecture in docs/APPLICATION-SERVICE-FEDERATION.md and docs/PUBLIC-GATEWAY.md. Extended H02/H03/H05/H06/H08/H09/H10/H11 acceptance requirements. Builders must read both contracts before implementing registration, routing or gateways. Documentation-only change; no runtime code, test, DNS, credential, tunnel, listener or deployment change. 0/11 gates remain closed.

## Mandatory source and Rust migration addendum — 2026-12-15

Added docs/REFERENCE-GUIDE.md and linked it from builder rules, startup, architecture and README. Verified selected pinned Arcum, Sentinel, SSDB, AMF and Terminal source paths and current native manifests; recorded separate dependency pins and Rust-only first-party runtime requirement. Exact owner v3.7 ZIP not accessible in current attachment mount or file search; no extraction/import or source parity claimed. Research PDF not inspected directly. Documentation-only; no runtime source changes, build or new test qualification. H01 remains blocked by source recovery; 0/11 closed.

## Owner archive recovered — 2026-12-15

GitHub commit 1612ab9d4cac827719e53b0dc59e89467a16147e contains original v3.7 ZIP, blob 6129511b82d15f92d53a70438f3fe5bfdf18a82c, SHA-256 773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f. All 198 members decoded in memory and CRC/size verified; selected source and manifest inspected. Original Arcum Workers V9 ranks, SQL record families and service-intent/regional-preflight semantics documented in docs/V37-SOURCE-INVENTORY.md. Prior missing-file blocker superseded. No archive code executed, no Rust code or native qualification added. H01 remains open; 0/11 qualified.

## Next builder prompt

Synchronize arcum-horizon main and read AGENTS.md, START-HERE.md and this checkpoint. Run read-only preflight on separate pinned local checkouts, capture real results, use the recovered exact historical v3.7 archive and compare its actual operational catalogues and decision pipeline against the reference repo. In bulk mode complete H01 source/compatibility inventory, then implement H02 Rust catalogue/zone contracts and native persistence with actual positive/negative tests. Reuse Auth/Sentinel/Mini/ANP/AMF; keep their existing pins until compatibility evidence supports changes. Keep all external gateways, ZERO and ANP execution gated. Continue existing Mini Horizon and Terminal V4 work independently; no unnecessary features, no GitHub Actions, no host installation, no unsupported PASS claims. Record source revisions, commands, failure evidence and next continuation.

Preserve dynamic application namespaces (Terminal V4 and SellxBuy are examples only), global/zonal MCP federation and explicit public HTTP domain routing. Use the new integration contracts and H05/H06/H10 acceptance requirements; keep Cloudflare optional, private tools inaccessible from public ingress, egress separately gated and application authority intact.

Read the mandatory REFERENCE-GUIDE.md first. Verify the recovered owner ZIP against docs/V37-SOURCE-INVENTORY.md, complete review and map actual legacy behavior to Rust, reuse native Sentinel/Auth/SSDB/AMF/ANP, verify dependency compatibility and never deploy a legacy backend or alternate authoritative store.
