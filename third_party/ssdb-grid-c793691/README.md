# libssdb

The canonical copy is `libssdb/` in [ssdb-grid](https://github.com/TEST11R/ssdb-grid), branch `build/canonical-grid`. The standalone repository is the imported history. New pins should use ssdb-grid.

`libssdb` is the client library. The SSDB engine is the separate server program. An application never links the engine.

| Database | Client library | Server engine |
|---|---|---|
| MySQL | libmysqlclient | mysqld |
| PostgreSQL | libpq | postgres |
| MariaDB | Connector/C | mariadbd |
| SSDB | libssdb | SSDB engine |

```text
Application
Website, mobile app, AI tool, backend
        |
        v
libssdb          runs inside the application
version check, contract offer, selection check
        |
        v
Database wire
frozen v1, or one negotiated contract
        |
        v
SSDB engine      runs on the database host
execution, storage, indexes, transactions, security
```

## What 0.1.0 versions

This release is the upgrade contract, not a socket driver. Query bytes, caller proofs, and storage stay in the engine. The library answers three questions before an application sends anything:

1. Is this crate new enough for the application, without jumping a compatibility line?
2. Which contract interval and capability bits may this application offer?
3. Did the engine keep every required bit? Optional bits may disappear. A denial is not retried as frozen v1.

Frozen sessions still use the existing hello `NSOU\x01` and never send the negotiation marker. Negotiated sessions send `0xffffffff` and a 20-byte offer, then require a 10-byte selection. Contract version 1 bits are `READ`, `MUTATE`, `FILTER`, `RELATION`, `TRAVERSE`, and `ATOMIC_BATCH`. The client sends frozen tag 9 (`relate`) and tag 10 (`traverse`) for a checked local reference. Contract version 2 adds `INTEGER_RANGE` and `PROJECTION_PAGE`. A version-1 offer never receives the version-2 bits. A denied selection is not retried as frozen v1.

`compat/catalog.json` is the same table for a non-Rust driver.

## Application use

```rust
let plan = libssdb::plan(libssdb::AppTarget {
    name: "shop-api",
    minimum_library: libssdb::Version::new(0, 1, 0),
    contract: libssdb::ContractRange { minimum: 1, maximum: 1 },
    required: libssdb::READ | libssdb::MUTATE,
    optional: libssdb::FILTER,
})?;
let offer = plan.encode_offer();
```

A `0.1.2` crate still satisfies an application that required `0.1.0`. A `0.2.0` crate does not. From `1.0`, the major must match and the version must be at least the application's minimum. Raising the oldest implemented contract is a new major line.

## Not in the default build

The default library answers the three questions above and does not open a socket. The optional `client` feature does open the Unix session, sign requests, and decode results. It is still not authorization, and a successful plan is not proof that a host has enabled a feature. See [the developer reference](../docs/DEVELOPER-REFERENCE.md).
