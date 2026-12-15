# Current checkpoint: HZ-028

See [HZ-028](HZ-028.md) and [test evidence](evidence/HZ-028/results.tsv).
Managed replacement now waits for dependent exit, and recovering a
provider does not restore old dependent readiness. Verified with real
disposable children, not live signed SSDB or Auth. Acceptance remains 0/11.
