use libssdb::client::{
    encode_request, Change, Compare, Endpoint, Filter, Operation, Profile, ScalarRef,
};

fn endpoint() -> Endpoint {
    Endpoint {
        socket: "/tmp/ssdb-test.sock".into(),
        uid: 1,
        gid: 1,
        key: "/tmp/ssdb-test.key".into(),
        reception: [2; 16],
        principal: [3; 16],
        read_delegation: [4; 16],
        write_delegation: [14; 16],
        building: [5; 16],
        floor: [9; 16],
        flat: [6; 16],
        epoch: 1,
        policy_epoch: 1,
        table: 1,
        request_bytes: 128,
        output_bytes: 128,
        records: 1,
        profile: Profile::Private,
        tables: Vec::new(),
    }
}

#[test]
fn frozen_read_matches_the_v1_vector() {
    let frame = encode_request(
        &endpoint(),
        [8; 16],
        &Operation::Read {
            row: 1,
            columns: &[0],
        },
    )
    .unwrap();
    let mut expected = b"NSOE\x01\x01".to_vec();
    for id in [[8; 16], [5; 16], [9; 16], [6; 16]] {
        expected.extend_from_slice(&id);
    }
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(&[1, 0]);
    assert_eq!(frame, expected);
}

#[test]
fn insert_text_and_integer_is_canonical() {
    let frame = encode_request(
        &endpoint(),
        [1; 16],
        &Operation::Insert {
            row: 7,
            values: &[ScalarRef::Text("mug"), ScalarRef::Integer(-4)],
        },
    )
    .unwrap();
    assert!(frame.starts_with(b"NSOE\x01\x02"));
    assert!(frame.windows(3).any(|bytes| bytes == b"mug"));
    assert!(frame.windows(8).any(|bytes| bytes == (-4i64).to_be_bytes()));
}

#[test]
fn filter_and_vault_configuration_are_explicit() {
    let frame = encode_request(
        &endpoint(),
        [1; 16],
        &Operation::Count {
            filter: Filter {
                column: 1,
                compare: Compare::Greater,
                value: ScalarRef::Integer(0),
            },
            limit: 8,
        },
    )
    .unwrap();
    assert_eq!(frame[5], 6);
    assert!(!Profile::Vault.allows_ordinary());
    assert!(Profile::Public.allows_ordinary());
}

#[test]
fn commit_requires_increasing_rows() {
    let values = [ScalarRef::Integer(1)];
    let rejected = encode_request(
        &endpoint(),
        [1; 16],
        &Operation::Commit {
            changes: &[
                libssdb::client::Change::Insert {
                    row: 4,
                    values: &values,
                },
                libssdb::client::Change::Insert {
                    row: 4,
                    values: &values,
                },
            ],
        },
    );
    assert!(rejected.is_err());
    let frame = encode_request(
        &endpoint(),
        [1; 16],
        &Operation::Commit {
            changes: &[libssdb::client::Change::Insert {
                row: 4,
                values: &values,
            }],
        },
    )
    .unwrap();
    assert_eq!(frame[5], 7);
    assert_eq!(frame[5 + 1 + 16 * 4 + 8], 1);
}

#[test]
fn commit_rejects_more_than_sixteen_changes() {
    let values = [ScalarRef::Integer(1)];
    let mut rows = Vec::new();
    for row in 1..=17 {
        rows.push(Change::Insert {
            row,
            values: &values,
        });
    }
    assert!(encode_request(&endpoint(), [1; 16], &Operation::Commit { changes: &rows }).is_err());
}
