#![forbid(unsafe_code)]
#[cfg(test)]
use amf_contracts::Identifier;
#[cfg(test)]
use horizon_core::{advisory::OperationName, catalogue::Name};

#[test]
fn identifier_acceptance_matches_pinned_amf() {
    let mut examples = vec![
        String::new(),
        "a".repeat(128),
        "a".repeat(129),
        "café".into(),
    ];
    examples.extend((0u8..=127).map(|b| (b as char).to_string()));
    for value in examples {
        assert_eq!(
            Name::parse(&value).is_ok(),
            Identifier::parse(value.clone()).is_ok(),
            "{value:?}"
        );
    }
}

#[test]
fn operation_acceptance_matches_pinned_amf() {
    let mut examples = vec![
        String::new(),
        "A".repeat(160),
        "A".repeat(161),
        "GET /items".into(),
        "A café".into(),
    ];
    examples.extend((0u8..=127).map(|b| format!("A{}", b as char)));
    examples.extend((0u8..=127).map(|b| format!("{}A", b as char)));
    for value in examples {
        assert_eq!(
            OperationName::parse(&value).is_some(),
            Identifier::parse_operation(value.clone()).is_ok(),
            "{value:?}"
        );
    }
}
