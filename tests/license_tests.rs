#![cfg(feature = "license")]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use forvalte::license::{LicenseClaims, LicenseError, PublicKeyEntry, verify_license};
use serde_json::json;

fn make_key(seed: u8, kid: &str) -> (SigningKey, PublicKeyEntry) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let entry = PublicKeyEntry::from_bytes(kid, sk.verifying_key().to_bytes());
    (sk, entry)
}

fn sign_jws(sk: &SigningKey, header: serde_json::Value, payload: serde_json::Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let sig = sk.sign(format!("{h}.{p}").as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{h}.{p}.{s}")
}

#[test]
fn valid_once_license_without_exp() {
    let (sk, key) = make_key(7, "kaaya-k1");
    let token = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "kaaya-k1"}),
        json!({
            "iss": "forvalte",
            "app": "kaaya",
            "jti": "lic_once_01",
            "plan": "kaaya_v1",
            "entitlements": ["kaaya_v1"],
            "label": "alice@example.test",
            "iat": 1_700_000_000
        }),
    );

    let claims = verify_license(&token, "kaaya", &[key], 1_900_000_000).expect("valid once license");
    assert_eq!(
        claims,
        LicenseClaims {
            iss: "forvalte".into(),
            app: "kaaya".into(),
            jti: "lic_once_01".into(),
            plan: "kaaya_v1".into(),
            entitlements: vec!["kaaya_v1".into()],
            capacity: None,
            label: Some("alice@example.test".into()),
            iat: 1_700_000_000,
            exp: None,
        }
    );
}

#[test]
fn valid_subscription_license_with_exp_and_capacity() {
    let (sk, key) = make_key(11, "tudasi-k2");
    let token = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "tudasi-k2"}),
        json!({
            "iss": "forvalte",
            "app": "tudasi",
            "jti": "lic_sub_01",
            "plan": "self_hosted",
            "entitlements": ["self_hosted", "sync"],
            "capacity": 5,
            "iat": 1_700_000_000,
            "exp": 1_700_086_400
        }),
    );

    let claims = verify_license(&token, "tudasi", &[key], 1_700_086_399).expect("valid before exp");
    assert_eq!(claims.capacity, Some(5));
    assert_eq!(claims.exp, Some(1_700_086_400));
    assert_eq!(claims.entitlements, vec!["self_hosted", "sync"]);
}

#[test]
fn rejects_wrong_alg_and_wrong_typ() {
    let (sk, key) = make_key(13, "k1");
    let payload = json!({
        "iss": "forvalte", "app": "kaaya", "jti": "j1",
        "plan": "v1", "entitlements": ["v1"], "iat": 100
    });

    let bad_alg = sign_jws(
        &sk,
        json!({"alg": "HS256", "typ": "forvalte-license+jwt", "kid": "k1"}),
        payload.clone(),
    );
    assert_eq!(
        verify_license(&bad_alg, "kaaya", std::slice::from_ref(&key), 200),
        Err(LicenseError::UnsupportedAlgorithm("HS256".into()))
    );

    let none_alg = sign_jws(
        &sk,
        json!({"alg": "none", "typ": "forvalte-license+jwt", "kid": "k1"}),
        payload.clone(),
    );
    assert_eq!(
        verify_license(&none_alg, "kaaya", std::slice::from_ref(&key), 200),
        Err(LicenseError::UnsupportedAlgorithm("none".into()))
    );

    let bad_typ = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "JWT", "kid": "k1"}),
        payload,
    );
    assert_eq!(
        verify_license(&bad_typ, "kaaya", &[key], 200),
        Err(LicenseError::InvalidType("JWT".into()))
    );
}

#[test]
fn rejects_tampered_payload() {
    let (sk, key) = make_key(19, "k1");
    let token = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "k1"}),
        json!({
            "iss": "forvalte", "app": "kaaya", "jti": "j1",
            "plan": "v1", "entitlements": ["v1"], "iat": 100
        }),
    );
    let mut parts: Vec<&str> = token.split('.').collect();
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": "forvalte", "app": "kaaya", "jti": "j1",
            "plan": "v2", "entitlements": ["v1", "v2"], "iat": 100
        }))
        .unwrap(),
    );
    parts[1] = &tampered_payload;
    let tampered = parts.join(".");
    assert_eq!(
        verify_license(&tampered, "kaaya", &[key], 200),
        Err(LicenseError::InvalidSignature)
    );
}

#[test]
fn rejects_wrong_app_and_wrong_issuer() {
    let (sk, key) = make_key(23, "k1");
    let token = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "k1"}),
        json!({
            "iss": "forvalte", "app": "emlir", "jti": "j1",
            "plan": "hosted", "entitlements": ["access"], "iat": 100
        }),
    );
    assert_eq!(
        verify_license(&token, "kaaya", std::slice::from_ref(&key), 200),
        Err(LicenseError::AppMismatch {
            expected: "kaaya".into(),
            actual: "emlir".into(),
        })
    );

    let wrong_iss = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "k1"}),
        json!({
            "iss": "other", "app": "kaaya", "jti": "j1",
            "plan": "v1", "entitlements": ["v1"], "iat": 100
        }),
    );
    assert_eq!(
        verify_license(&wrong_iss, "kaaya", &[key], 200),
        Err(LicenseError::InvalidIssuer("other".into()))
    );
}

#[test]
fn rejects_unknown_kid() {
    let (sk, _key) = make_key(29, "k-new");
    let (_sk_old, old_key) = make_key(31, "k-old");
    let token = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "k-new"}),
        json!({
            "iss": "forvalte", "app": "kaaya", "jti": "j1",
            "plan": "v1", "entitlements": ["v1"], "iat": 100
        }),
    );
    assert_eq!(
        verify_license(&token, "kaaya", &[old_key], 200),
        Err(LicenseError::UnknownKey("k-new".into()))
    );
}

#[test]
fn rejects_expired_at_boundary_and_after() {
    let (sk, key) = make_key(37, "k1");
    let token = sign_jws(
        &sk,
        json!({"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "k1"}),
        json!({
            "iss": "forvalte", "app": "tudasi", "jti": "j1",
            "plan": "self_hosted", "entitlements": ["self_hosted"], "iat": 100, "exp": 500
        }),
    );
    assert_eq!(
        verify_license(&token, "tudasi", std::slice::from_ref(&key), 500),
        Err(LicenseError::Expired { exp: 500 })
    );
    assert_eq!(
        verify_license(&token, "tudasi", &[key], 501),
        Err(LicenseError::Expired { exp: 500 })
    );
}
