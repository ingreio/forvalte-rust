#![cfg(feature = "webhook")]

use forvalte::webhook::{DEFAULT_TOLERANCE_SECONDS, verify_webhook};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/webhook-vectors.json")).unwrap()).unwrap()
}

#[test]
fn shared_webhook_vectors() {
    let v = vectors();
    let (secret, now, tol) = (v["secret"].as_str().unwrap(), v["now"].as_i64().unwrap(), v["toleranceSeconds"].as_i64().unwrap());
    assert_eq!(tol, DEFAULT_TOLERANCE_SECONDS);
    for c in v["cases"].as_array().unwrap() {
        let got = verify_webhook(c["body"].as_str().unwrap().as_bytes(), c["header"].as_str().unwrap(), secret, now, tol);
        assert_eq!(got, c["valid"].as_bool().unwrap(), "case {}", c["name"]);
    }
}

#[test]
fn rejects_empty_and_non_numeric_headers() {
    let v = vectors();
    let c = &v["cases"][0];
    let body = c["body"].as_str().unwrap().as_bytes();
    let sig = c["header"].as_str().unwrap().split_once(',').unwrap().1;
    for header in [String::new(), format!("t=,{sig}"), format!("t=-1,{sig}"), format!("t=abc,{sig}")] {
        assert!(!verify_webhook(body, &header, v["secret"].as_str().unwrap(), v["now"].as_i64().unwrap(), 300), "{header}");
    }
}
