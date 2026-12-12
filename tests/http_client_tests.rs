#![cfg(feature = "http")]

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use forvalte::http::{Client, escape_path_segment};
use forvalte::types::{
    CheckoutRequest, Evidence, ExchangeLicenseRequest, GoogleReplacement, IdempotencyKey, IssueLicenseRequest, IssuedLicense, Link,
    Provider, PurchaseContext, PurchaseContextRequest, PurchaseRequest, RefreshLicenseRequest, RestoreRequest,
};

#[derive(Clone, Debug)]
struct CapturedRequest {
    method_and_path: String,
    headers: String,
    body: String,
}

async fn spawn_mock_server(
    responses: Vec<(u16, &'static str)>,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        for (status, body) in responses {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end;
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let content_len: usize = headers_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
            let first_line = headers_str.lines().next().unwrap_or("").to_owned();
            let body_str = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).into_owned();
            cap_clone.lock().await.push(CapturedRequest {
                method_and_path: first_line,
                headers: headers_str,
                body: body_str,
            });
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nX-Request-ID: req_mock_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        }
    });

    (format!("http://{addr}"), captured)
}

#[tokio::test]
async fn direct_license_lifecycle_uses_server_key_and_escapes_id() {
    use forvalte::types::{IssueDirectLicenseRequest, LicenseChanges};

    let (base, captured) = spawn_mock_server(vec![
        (200, r#"{"id":"lic/1","license":"fixture","licenseKey":"fixture-key","keyId":"k1"}"#),
        (200, r#"{"id":"lic/1","license":"new-fixture","keyId":"k1"}"#),
        (200, r#"{"id":"lic/1","revoked":true}"#),
    ]).await;
    let client = Client::new(base, "server-key");
    let issued = client.issue_direct_license(&IssueDirectLicenseRequest {
        plan_id: "pro".into(),
        customer_id: Some("buyer".into()),
        changes: LicenseChanges { capacity: Some(3), label: None, expires_at: None },
    }, &IdempotencyKey::new("retry-key")).await.unwrap();
    assert_eq!(issued.id, "lic/1");
    assert_eq!(issued.key_id, "k1");
    assert!(issued.license_key.is_some());
    assert!(!format!("{issued:?}").contains("fixture"));
    let extended = client.extend_license(&issued.id, &LicenseChanges {
        expires_at: Some(String::new()), capacity: None, label: None,
    }).await.unwrap();
    assert_eq!(extended.id, issued.id);
    assert!(extended.license_key.is_none());
    assert!(client.revoke_license(&issued.id).await.unwrap().revoked);

    let requests = captured.lock().await;
    assert_eq!(requests[0].method_and_path, "POST /v1/licenses HTTP/1.1");
    assert_eq!(requests[1].method_and_path, "PATCH /v1/licenses/lic%2F1 HTTP/1.1");
    assert_eq!(requests[2].method_and_path, "DELETE /v1/licenses/lic%2F1 HTTP/1.1");
    assert!(requests[0].headers.contains("idempotency-key: retry-key"));
    assert!(requests.iter().all(|r| r.headers.contains("authorization: Bearer server-key")));
    assert_eq!(serde_json::from_str::<serde_json::Value>(&requests[0].body).unwrap(),
        serde_json::json!({"planId": "pro", "customerId": "buyer", "capacity": 3}));
    assert_eq!(requests[1].body, r#"{"expiresAt":""}"#);
    assert!(requests[2].body.is_empty());
}

#[test]
fn debug_redacts_api_key_urls_tokens_and_license_keys() {
    let client = Client::new("https://api.forvalte.test", "fv_live_super_secret_key_999");
    let client_dbg = format!("{client:?}");
    assert!(!client_dbg.contains("fv_live_super_secret_key_999"));
    assert!(client_dbg.contains("[REDACTED]"));

    let link = Link {
        provider: Provider::Stripe,
        url: "https://checkout.stripe.com/c/pay/cs_live_secret_capability_url".into(),
    };
    let link_dbg = format!("{link:?}");
    assert!(!link_dbg.contains("cs_live_secret_capability_url"));
    assert!(link_dbg.contains("[REDACTED]"));

    let issued = IssuedLicense {
        license: "hdr.pay.sig".into(),
        license_key: Some("fv_lic_secret_phone_home_key".into()),
        id: Some("lic_1".into()),
        expires_at: None,
    };
    let issued_dbg = format!("{issued:?}");
    assert!(!issued_dbg.contains("fv_lic_secret_phone_home_key"));

    let refresh = RefreshLicenseRequest {
        license_key: "fv_lic_secret_refresh_key".into(),
    };
    assert!(!format!("{refresh:?}").contains("fv_lic_secret_refresh_key"));

    let ev = Evidence::Google {
        purchase_token: "play-secret-token-xyz".into(),
    };
    assert!(!format!("{ev:?}").contains("play-secret-token-xyz"));

    let repl = GoogleReplacement {
        old_purchase_token: "old-secret-token-xyz".into(),
        replacement_mode: "CHARGE_PRORATED_PRICE".into(),
    };
    assert!(!format!("{repl:?}").contains("old-secret-token-xyz"));
}

#[test]
fn url_escapes_customer_id_path_segments() {
    assert_eq!(escape_path_segment("simple_user-1.2~"), "simple_user-1.2~");
    assert_eq!(escape_path_segment("auth0|user/42?x=1#frag"), "auth0%7Cuser%2F42%3Fx%3D1%23frag");
    assert_eq!(escape_path_segment("a b+c%d"), "a%20b%2Bc%25d");
}

#[tokio::test]
async fn mock_http_round_trip_purchase_context_issue_and_refresh_license() {
    let ctx_resp = r#"{
        "provider": "google",
        "id": "ctx-google-1",
        "productId": "hosted-seats-2",
        "basePlanId": "monthly",
        "offerId": "free-trial",
        "appAccountToken": "acct-sha256-hex",
        "capacity": 2,
        "replacement": {
            "oldPurchaseToken": "old-tok-1",
            "replacementMode": "CHARGE_PRORATED_PRICE"
        }
    }"#;
    let issue_resp = r#"{
        "id": "lic_123",
        "license": "aaa.bbb.ccc",
        "licenseKey": "lk_secret_123",
        "expiresAt": "2027-01-01T00:00:00Z"
    }"#;
    let refresh_resp = r#"{
        "license": "ddd.eee.fff",
        "expiresAt": "2027-02-01T00:00:00Z"
    }"#;

    let (base_url, captured) = spawn_mock_server(vec![
        (200, ctx_resp),
        (200, issue_resp),
        (200, refresh_resp),
    ])
    .await;

    let client = Client::new(base_url, "fv_test_bearer_key");
    let customer_id = "org/user|1?a=b";

    // 1. purchase_context (verifies URL escaping, Bearer auth, Idempotency-Key, and GoogleContext oneOf)
    let ctx = client
        .purchase_context(
            customer_id,
            &PurchaseContextRequest {
                offering_id: "hosted_monthly".into(),
                provider: Provider::Google,
                quantity: Some(2),
            },
            &IdempotencyKey::new("idem-ctx-1"),
        )
        .await
        .expect("purchase_context ok");
    match ctx {
        PurchaseContext::Google(g) => {
            assert_eq!(g.id, "ctx-google-1");
            assert_eq!(g.base_plan_id.as_deref(), Some("monthly"));
            assert_eq!(g.offer_id.as_deref(), Some("free-trial"));
            assert_eq!(g.replacement.as_ref().unwrap().replacement_mode, "CHARGE_PRORATED_PRICE");
        }
        other => panic!("expected GoogleContext, got {other:?}"),
    }

    // 2. issue_license
    let issued = client
        .issue_license(
            customer_id,
            &IssueLicenseRequest {
                plan_id: Some("self_hosted".into()),
                label: Some("team@example.test".into()),
            },
            &IdempotencyKey::new("idem-lic-1"),
        )
        .await
        .expect("issue_license ok");
    assert_eq!(issued.license, "aaa.bbb.ccc");
    assert_eq!(issued.license_key.as_deref(), Some("lk_secret_123"));

    // 3. refresh_license (public endpoint: NO Authorization header)
    let refreshed = client
        .refresh_license(
            "tudasi",
            &RefreshLicenseRequest {
                license_key: "lk_secret_123".into(),
            },
        )
        .await
        .expect("refresh_license ok");
    assert_eq!(refreshed.license, "ddd.eee.fff");

    let reqs = captured.lock().await;
    assert_eq!(reqs.len(), 3);

    assert!(reqs[0].method_and_path.starts_with("POST /v1/customers/org%2Fuser%7C1%3Fa%3Db/purchase-contexts "));
    assert!(reqs[0].headers.to_ascii_lowercase().contains("authorization: bearer fv_test_bearer_key"));
    assert!(reqs[0].headers.to_ascii_lowercase().contains("idempotency-key: idem-ctx-1"));
    assert!(reqs[0].headers.to_ascii_lowercase().contains(concat!("user-agent: forvalte-rust/", env!("CARGO_PKG_VERSION"))));

    assert!(reqs[1].method_and_path.starts_with("POST /v1/customers/org%2Fuser%7C1%3Fa%3Db/licenses "));
    assert!(reqs[1].headers.to_ascii_lowercase().contains("idempotency-key: idem-lic-1"));

    assert!(reqs[2].method_and_path.starts_with("POST /v1/apps/tudasi/licenses/refresh "));
    assert!(!reqs[2].headers.to_ascii_lowercase().contains("authorization:"));
    assert!(reqs[2].body.contains("\"licenseKey\":\"lk_secret_123\""));
}

#[tokio::test]
async fn mock_http_parses_structured_errors_and_license_keys() {
    use forvalte::types::{ErrorCode, NextAction};

    let err_503 = r#"{"error":{"code":"provider_unavailable","message":"App Store unavailable","requestId":"req_503","nextAction":"retry"}}"#;
    let keys_resp = r#"{"keys":[{"keyId":"k1","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#;
    let (base_url, captured) = spawn_mock_server(vec![(503, err_503), (200, keys_resp)]).await;
    let client = Client::new(base_url, "fv_test_key");

    let err = client.entitlement("user/1").await.unwrap_err();
    assert_eq!(err.status, 503);
    assert_eq!(err.code, ErrorCode::ProviderUnavailable);
    assert_eq!(err.request_id, "req_503");
    assert_eq!(err.next_action, Some(NextAction::Retry));
    assert!(err.is_retryable());
    assert!(!err.should_finish());

    let keys = client.license_keys("kaaya").await.expect("license_keys ok");
    assert_eq!(keys.keys.len(), 1);
    assert_eq!(keys.keys[0].kid, "k1");

    let reqs = captured.lock().await;
    assert!(reqs[0].method_and_path.starts_with("GET /v1/customers/user%2F1/entitlement "));
    assert!(reqs[1].method_and_path.starts_with("GET /v1/apps/kaaya/license-keys "));
    assert!(!reqs[1].headers.to_ascii_lowercase().contains("authorization:"));
}

#[test]
fn license_keys_response_parses_key_id_wire_field() {
    use forvalte::types::LicenseKeysResponse;

    let parsed: LicenseKeysResponse = serde_json::from_str(
        r#"{"keys":[{"keyId":"k1","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#,
    )
    .expect("parse LicenseKeysResponse with keyId");
    assert_eq!(parsed.keys.len(), 1);
    assert_eq!(parsed.keys[0].kid, "k1");
    assert_eq!(parsed.keys[0].public_key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
}

#[tokio::test]
async fn microsoft_evidence_routes_to_transactions_and_license_exchange() {
    let verified = r#"{"state":"verified","entitlement":{"plan":"hosted","status":"active","endsAt":null,"accessUntil":null,"offeringId":null,"interval":null,"offeringIdAtRenewal":null,"intervalAtRenewal":null,"provider":"microsoft","renewsAt":null,"manage":null,"capacityAtRenewal":null}}"#;
    let license = r#"{"license":"lic.jwt","licenseKey":"fv_lic_ms","keyId":"k1"}"#;
    let (base, captured) = spawn_mock_server(vec![(200, verified), (200, verified), (200, license)]).await;
    let client = Client::new(base, "sk_test");
    let ev = Evidence::Microsoft { store_id: "9N1".into(), collections_id: "col-id".into(), purchase_id: Some("pur-id".into()) };
    let key = IdempotencyKey::for_evidence(&ev);
    let res = client.submit_purchase("u1", &PurchaseRequest { purchase_context_id: Some("ctx-1".into()), evidence: ev.clone() }, &key).await.unwrap();
    assert_eq!(res.entitlement.provider, Some(Provider::Microsoft));
    client.submit_restore("u1", &RestoreRequest { evidence: ev.clone() }, &key).await.unwrap();
    let issued = client.exchange_license("my app", &ExchangeLicenseRequest { evidence: ev, label: None }).await.unwrap();
    assert_eq!(issued.license_key.as_deref(), Some("fv_lic_ms"));

    let reqs = captured.lock().await;
    assert!(reqs[0].method_and_path.starts_with("POST /v1/customers/u1/microsoft/transactions "));
    let body: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(body, serde_json::json!({"storeId":"9N1","collectionsId":"col-id","purchaseId":"pur-id","purchaseContextId":"ctx-1"}));
    assert!(reqs[0].headers.contains(key.as_str()));
    assert!(reqs[1].method_and_path.starts_with("POST /v1/customers/u1/microsoft/transactions "));
    assert!(!reqs[1].body.contains("purchaseContextId"));
    assert!(reqs[2].method_and_path.starts_with("POST /v1/apps/my%20app/licenses/exchange "));
    assert!(!reqs[2].headers.to_ascii_lowercase().contains("authorization"));
    let body: serde_json::Value = serde_json::from_str(&reqs[2].body).unwrap();
    assert_eq!(body, serde_json::json!({"provider":"microsoft","storeId":"9N1","collectionsId":"col-id","purchaseId":"pur-id"}));
}

#[tokio::test]
async fn checkout_serializes_optional_provider() {
    let link_resp = r#"{"provider":"paypal","url":"https://paypal.example.test/checkout"}"#;
    let (base, captured) = spawn_mock_server(vec![(200, link_resp)]).await;
    let client = Client::new(base, "sk_test");
    let link = client.checkout("u1", &CheckoutRequest {
        offering_id: "hosted_monthly".into(),
        quantity: Some(2),
        email: None,
        provider: Some(Provider::Paypal),
    }, &IdempotencyKey::new("k-pp")).await.unwrap();
    assert_eq!(link.provider, Provider::Paypal);
    let reqs = captured.lock().await;
    assert_eq!(serde_json::from_str::<serde_json::Value>(&reqs[0].body).unwrap(),
        serde_json::json!({"offeringId":"hosted_monthly","quantity":2,"provider":"paypal"}));
}

#[tokio::test]
async fn identify_sends_put_without_idempotency_key_and_supports_user_token() {
    use forvalte::types::IdentifyRequest;

    let (base, captured) = spawn_mock_server(vec![
        (200, r#"{"id":"org/user|1"}"#),
        (200, r#"{"id":"org/user|1"}"#),
    ]).await;

    let srv_client = Client::new(&base, "fvt_sec_test");
    let res = srv_client.identify("org/user|1", &IdentifyRequest::default()).await.unwrap();
    assert_eq!(res.id, "org/user|1");

    let pub_client = Client::new(&base, "fvt_pub_test").with_user_token("oidc.secret.jwt");
    assert!(!format!("{pub_client:?}").contains("oidc.secret.jwt"));
    let res = pub_client.identify("org/user|1", &IdentifyRequest::default().with_name("").with_email("ada@example.test")).await.unwrap();
    assert_eq!(res.id, "org/user|1");

    let reqs = captured.lock().await;
    assert_eq!(reqs[0].method_and_path, "PUT /v1/customers/org%2Fuser%7C1 HTTP/1.1");
    assert_eq!(reqs[0].body, "{}");
    assert!(reqs[0].headers.to_ascii_lowercase().contains("authorization: bearer fvt_sec_test"));
    assert!(!reqs[0].headers.to_ascii_lowercase().contains("idempotency-key:"));
    assert!(!reqs[0].headers.to_ascii_lowercase().contains("x-forvalte-user-token:"));

    assert_eq!(reqs[1].method_and_path, "PUT /v1/customers/org%2Fuser%7C1 HTTP/1.1");
    assert_eq!(reqs[1].body, r#"{"name":"","email":"ada@example.test"}"#);
    assert!(reqs[1].headers.to_ascii_lowercase().contains("authorization: bearer fvt_pub_test"));
    assert!(reqs[1].headers.to_ascii_lowercase().contains("x-forvalte-user-token: oidc.secret.jwt"));
    assert!(!reqs[1].headers.to_ascii_lowercase().contains("idempotency-key:"));
}
