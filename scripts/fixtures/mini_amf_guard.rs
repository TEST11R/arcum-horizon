#![forbid(unsafe_code)]

#[test]
fn exact_scope_replay_revocation_and_tenant_denial() {
    use mh_amf::{grant_for, invocation, LaboratoryGuard};
    let scope = invocation(
        "tenant-a", "shop", "items", "read", b"payload", 100, [1; 16], 1,
    )
    .unwrap();
    let guard = LaboratoryGuard::memory();
    let other_tenant = invocation(
        "tenant-b", "shop", "items", "read", b"payload", 100, [1; 16], 1,
    )
    .unwrap();
    let other_payload = invocation(
        "tenant-a",
        "shop",
        "items",
        "read",
        b"different",
        100,
        [1; 16],
        1,
    )
    .unwrap();
    guard.insert(&grant_for(scope.clone())).unwrap();
    assert!(guard.authorize(&other_tenant, 10).is_err());
    assert!(guard.authorize(&other_payload, 10).is_err());
    assert!(guard.authorize(&scope, 10).is_ok());
    assert!(guard.authorize(&scope, 10).is_err());

    let revoked = invocation(
        "tenant-a", "shop", "items", "read", b"payload", 100, [2; 16], 1,
    )
    .unwrap();
    guard.insert(&grant_for(revoked.clone())).unwrap();
    assert!(guard.revoke(&revoked).unwrap());
    assert!(guard.authorize(&revoked, 10).is_err());
}
