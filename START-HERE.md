# Start here — HZ-000

1. Read AGENTS.md, docs/REFERENCE-GUIDE.md, docs/V37-SOURCE-INVENTORY.md, docs/ARCHITECTURE.md, docs/APPLICATION-SERVICE-FEDERATION.md and docs/PUBLIC-GATEWAY.md.
2. Read pipeline/upstreams.tsv (observed source revisions, not a compatible dependency lock) and pipeline/milestones.json.
3. Use local, separate checkouts named as in the manifest under an authorized lab directory. Run `sh scripts/preflight.sh /absolute/path/to/checkouts`. The script only checks exact HEAD and clean checkout state; it never fetches, builds or modifies them.
4. Use the owner-supplied arcum-horizon-v37-source.zip now in the repo. Verify the pinned digest in docs/V37-SOURCE-INVENTORY.md, complete the source review and behavior mapping before migrating; the router-manager GitHub tree alone is incomplete. Never import keys, certificates, tokens, databases, or private runtime state.
5. Reconcile native dependency compatibility across Mini, ANP, Auth, Sentinel, AMF and SSDB. Use the existing upstream test runners in isolated workspaces with their documented pins. No GitHub Actions.
6. Start H01/H02, preserving the historical 12-stage decision pipeline and existing Mini/Terminal development. Update the checkpoint with actual results.

No deployment target or credentials have been provisioned here.
