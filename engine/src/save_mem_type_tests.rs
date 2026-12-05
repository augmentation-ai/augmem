// Schema tests of the native parser itself. No test engine/encoder/HTTP mock.
use super::parse_save_mem_type;
use crate::node::MemType;
use serde_json::json;

#[test]
fn missing_and_unrecognized_writer_labels_remain_unknown() {
    assert_eq!(parse_save_mem_type(&json!({})), Ok(MemType::Unknown));
    assert_eq!(
        parse_save_mem_type(&json!({"mem_type":"future-kind"})),
        Ok(MemType::Unknown)
    );
}

#[test]
fn writer_labels_use_the_native_ingest_table() {
    for label in [
        "episodic",
        "semantic",
        "decision",
        "rule",
        "trait",
        "observation",
        "event",
        "system_status",
        "unknown",
    ] {
        let expected = MemType::parse(label);
        assert_eq!(
            parse_save_mem_type(&json!({"mem_type": label})),
            Ok(expected)
        );
        assert_eq!(parse_save_mem_type(&json!({"type": label})), Ok(expected));
    }
}

#[test]
fn equivalent_aliases_are_allowed_but_conflicts_are_refused() {
    assert_eq!(
        parse_save_mem_type(&json!({"mem_type":"system_status", "type":"system-status"})),
        Ok(MemType::SystemStatus)
    );
    assert!(parse_save_mem_type(&json!({"mem_type":"decision", "type":"event"})).is_err());
}

#[test]
fn malformed_types_fail_instead_of_silently_dropping_classification() {
    for value in [json!(null), json!(true), json!(3), json!([]), json!({})] {
        assert!(parse_save_mem_type(&json!({"mem_type": value})).is_err());
        assert!(parse_save_mem_type(&json!({"type": value})).is_err());
    }
}

#[test]
fn importance_uses_one_contract_across_native_transports() {
    use crate::node::parse_save_importance;
    assert_eq!(parse_save_importance(None), Ok(0.5));
    for value in [0.0, 0.8, 1.0] {
        assert_eq!(parse_save_importance(Some(&json!(value))), Ok(value as f32));
    }
    for value in [
        json!(null),
        json!(true),
        json!("high"),
        json!(-0.1),
        json!(1.1),
    ] {
        assert!(parse_save_importance(Some(&value)).is_err());
    }
}
