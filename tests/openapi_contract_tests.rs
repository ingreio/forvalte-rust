#![cfg(feature = "flow")]

use forvalte::types::{CustomerRelease, Entitlement, ErrorCode, Offerings, Provider, ProviderMapping};
use serde_json::Value;

#[test]
fn deserializes_all_openapi_examples() {
    let spec: Value = serde_json::from_str(include_str!("../testdata/openapi.json")).unwrap();
    let schemas = &spec["components"]["schemas"];

    for (i, ex) in schemas["Entitlement"]["examples"].as_array().unwrap().iter().enumerate() {
        let ent: Entitlement = serde_json::from_value(ex.clone())
            .unwrap_or_else(|e| panic!("Entitlement example {i} failed to deserialize: {e}"));
        assert!(!ent.plan.is_empty());
    }

    for (i, ex) in schemas["Offerings"]["examples"].as_array().unwrap().iter().enumerate() {
        let offs: Offerings = serde_json::from_value(ex.clone())
            .unwrap_or_else(|e| panic!("Offerings example {i} failed to deserialize: {e}"));
        assert!(!offs.offerings.is_empty());
    }

    for (i, ex) in schemas["CustomerRelease"]["examples"].as_array().unwrap().iter().enumerate() {
        let _rel: CustomerRelease = serde_json::from_value(ex.clone())
            .unwrap_or_else(|e| panic!("CustomerRelease example {i} failed to deserialize: {e}"));
    }
}

#[test]
fn open_enums_and_provider_mapping_tolerate_future_values() {
    let code: ErrorCode = serde_json::from_str("\"future_new_code\"").unwrap();
    assert_eq!(code, ErrorCode::Unknown("future_new_code".into()));
    assert_eq!(serde_json::to_string(&code).unwrap(), "\"future_new_code\"");

    let provider: Provider = serde_json::from_str("\"future_store\"").unwrap();
    assert_eq!(provider, Provider::Unknown("future_store".into()));
    assert_eq!(serde_json::from_str::<Provider>("\"microsoft\"").unwrap(), Provider::Microsoft);
    assert_eq!(serde_json::from_str::<Provider>("\"paypal\"").unwrap(), Provider::Paypal);
    assert_eq!(serde_json::from_str::<Provider>("\"polar\"").unwrap(), Provider::Polar);
    assert_eq!(serde_json::from_str::<Provider>("\"paddle\"").unwrap(), Provider::Paddle);
    assert_eq!(serde_json::from_str::<Provider>("\"square\"").unwrap(), Provider::Square);

    let mapping: ProviderMapping = serde_json::from_str(
        r#"{"provider":"microsoft","storeId":"ms_123","quantityMode":"fixed"}"#,
    )
    .unwrap();
    assert_eq!(mapping, ProviderMapping::Unknown);
}
