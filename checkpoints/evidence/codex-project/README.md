# Central project continuation

Codex branch `codex/catalogue-recovery-proof`. Parent
`1d0ad8caf66d2ae13806b24aa113e021190f0df1`. Canonical HZ-108
`39fd8b68d70ba2cd383814cafea9cc24ab250fa8` integrated at
`8619fe1c23fbda0c289ae3dbe2f9f82c18863e8b`. H01 inventory
`8a34bdff3b9ab30efdeb8af972f592e3a62237c5`. H07 policy
`0b4bf29872775a0df2cc5bdac1024ade74398704`. Subsequent canonical
HZ-110 input `16e16ad9ff0706c074915376f065c7f34eeac548`.

Same [pinned CLI and Rust environment](../codex-catalogue-recovery/README.md).
From repository root, each command exited 0.

```bash
git fetch origin dev/hz-002-native-catalogue codex/catalogue-recovery-proof
git merge --no-commit --no-ff 39fd8b68d70ba2cd383814cafea9cc24ab250fa8
sh scripts/test-central-read.sh --offline-only >../sync108.log 2>&1
python3 scripts/fixtures/v37_inventory.py --print > docs/v37-inventory.tsv
python3 scripts/fixtures/v37_inventory.py
sha256sum arcum-horizon-v37-source.zip docs/v37-inventory.tsv ../sync108.log
git hash-object arcum-horizon-v37-source.zip
sh scripts/build-local.sh >../workforce.log 2>&1
cargo clippy --workspace --locked --offline --all-targets -- -D warnings >../workforce-clippy.log 2>&1
sh scripts/build-local.sh >../workforce-final.log 2>&1
cargo clippy --workspace --locked --offline --all-targets -- -D warnings >../workforce-clippy-final.log 2>&1
rustfmt --edition 2021 --check crates/horizon-core/src/workforce.rs
sh scripts/test-central-read.sh --offline-only >../central108.log 2>&1
git fetch origin dev/hz-002-native-catalogue
git merge --no-commit --no-ff 16e16ad9ff0706c074915376f065c7f34eeac548
sh scripts/test-central-read.sh --offline-only >../central110.log 2>&1
git diff --cached --check
```

H01 verified the original archive, all 198 members and two tamper denials.
See [review limitations](../../../docs/V37-SOURCE-INVENTORY.md). H07 core
passed 29 + 10 tests including all rank combinations. No worker assignment
or execution was attempted. No listener, deployment or acceptance change.

## Continuation prompt

Continue H01 through H11 on this isolated branch. Recheck remote heads,
keep Dot's lifecycle work separate, and preserve the existing migration
safeguards. Connect H07 eligibility to scoped, verified worker package
and owner evidence. Keep research disabled and do not grant execution.
All 11 formal gates remain open.
