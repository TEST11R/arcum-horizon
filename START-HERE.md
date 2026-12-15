# Start here — HZ-000

1. Read AGENTS.md, docs/ARCHITECTURE.md, docs/APPLICATION-SERVICE-FEDERATION.md and docs/PUBLIC-GATEWAY.md.
2. Read pipeline/upstreams.tsv (observed source revisions, not a compatible dependency lock) and pipeline/milestones.json.
3. Use local, separate checkouts named as in the manifest under an authorized lab directory. Run `sh scripts/preflight.sh /absolute/path/to/checkouts`. The script only checks exact HEAD and clean checkout state; it never fetches, builds or modifies them.
4. Recover and inspect the historical full Horizon v3.7 ZIP separately: the router-manager GitHub tree is only a portable reference for parts of that runtime. Verify archive provenance and inventory before migrating. Never import keys, certificates, tokens, databases, or private runtime state.
5. Reconcile native dependency compatibility across Mini, ANP, Auth, Sentinel, AMF and SSDB. Use the existing upstream test runners in isolated workspaces with their documented pins. No GitHub Actions.
6. Start H01/H02, preserving the historical 12-stage decision pipeline and existing Mini/Terminal development. Update the checkpoint with actual results.

No deployment target or credentials have been provisioned here.
