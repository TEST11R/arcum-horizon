# Arcum Horizon

Global control plane for independent Zero OS zones. One Mini Horizon runtime per zone (EU-1, EU-2, US-1, US-2 are examples). Central Horizon manages discovery, authorized routing/relay and external exit, central Auth, Sentinel, and two workforce catalogue families (Arcum and Sentinel). Direct zone-to-zone communication is allowed only under current exact authority.

This repository is the Rust-native integration line, not a release or a replacement for existing upstream development. No production activation or qualification is claimed.

Start with [AGENTS.md](AGENTS.md), [START-HERE.md](START-HERE.md), and [current checkpoint](checkpoints/LATEST.md). Local-first only: no GitHub Actions, hosted CI, automatic deployment or host installation. Preserve Vault/DBFE ownership and existing upstream pins until reviewed.
