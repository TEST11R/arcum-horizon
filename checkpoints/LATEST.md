# Current checkpoint: HZ-338

See [HZ-338](HZ-338.md). ANP attempts fail closed on an unknown outcome.
Reconnect classification does not replay partitioned traffic. Release
admission refuses an unsigned or previously failed digest. `arcum-http`
on the file rack reports `sealed-file`, which the Horizon client rejects,
so no allow was claimed. H01–H11 stay open.
