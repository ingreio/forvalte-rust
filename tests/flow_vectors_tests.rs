#![cfg(feature = "flow")]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use forvalte::flow::{
    AppServer, Entitlement, ErrorCode, Evidence, FlowOutcome, ForvalteError, GoogleReplacement,
    IdempotencyKey, MicrosoftContext, MicrosoftTransactionRequest, NextAction, Provider, PurchaseContext, PurchaseContextRequest, PurchaseFlow,
    PurchaseRequest, PurchaseResult, RestoreRequest, Status, Store, StoreError, StorePurchase,
    StoreTransaction, ekaa_payload,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct FlowVectors {
    buy_cases: Vec<BuyCase>,
    microsoft_buy_cases: Vec<BuyCase>,
    restore_drain_cases: Vec<RestoreDrainCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuyCase {
    name: String,
    offering_id: String,
    seats: Option<u32>,
    context: PurchaseContext,
    store_steps: Vec<StoreStep>,
    server_submit: Option<ServerSubmit>,
    expect: BuyExpect,
}

#[derive(Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum StoreStep {
    #[serde(rename_all = "camelCase")]
    Purchased {
        finish_token: String,
        evidence: Evidence,
    },
    Cancelled,
    Pending,
    OfferUnavailable {
        message: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerSubmit {
    status: u16,
    code: Option<String>,
    next_action: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuyExpect {
    outcome: String,
    finish_called: bool,
    finished_token: Option<String>,
    store_purchase_calls: usize,
    submit_calls: usize,
    code: Option<String>,
    purchase_context_id_sent: Option<bool>,
    second_attempt_offer_id_present: Option<bool>,
    second_attempt_base_plan_id: Option<String>,
    expected_replacement: Option<GoogleReplacement>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreDrainCase {
    name: String,
    provider: Provider,
    transactions: Vec<DrainTx>,
    expect: DrainExpect,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DrainTx {
    finish_token: String,
    evidence: Evidence,
    server_submit: ServerSubmit,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DrainExpect {
    finished_tokens: Vec<String>,
    entitlement_calls: usize,
    outcomes: Vec<String>,
}

fn sample_entitlement() -> Entitlement {
    Entitlement {
        plan: "hosted".into(),
        status: Status::Active,
        grants: BTreeMap::from([("access".into(), true)]),
        entitlements: BTreeMap::new(),
        ends_at: None,
        purchases: vec![],
        subscriptions: vec![],
        capacity: 1,
        access_until: Some("2027-01-01T00:00:00Z".into()),
        offering_id: Some("hosted_monthly".into()),
        interval: Some("month".into()),
        offering_id_at_renewal: None,
        interval_at_renewal: None,
        provider: Some(Provider::Apple),
        renews_at: Some("2027-01-01T00:00:00Z".into()),
        will_renew: true,
        manage: Some("app_store".into()),
        provisional: false,
        trial_eligible: false,
        capacity_at_renewal: Some(1),
        next_actions: vec![NextAction::Manage],
        environment: Some("sandbox".into()),
    }
}

fn submit_to_result(s: &ServerSubmit) -> Result<PurchaseResult, ForvalteError> {
    if s.status == 200 {
        return Ok(PurchaseResult {
            state: "verified".into(),
            entitlement: sample_entitlement(),
        });
    }
    if s.status == 0 {
        return Err(ForvalteError::transport("simulated network failure"));
    }
    Err(ForvalteError {
        status: s.status,
        code: ErrorCode::from(s.code.clone().unwrap_or_else(|| "unknown".into())),
        message: "simulated refusal".into(),
        request_id: "req_vec".into(),
        next_action: s.next_action.clone().map(NextAction::from),
    })
}

struct MockStore {
    steps: Mutex<VecDeque<Result<StorePurchase, StoreError>>>,
    restore_txs: Mutex<Vec<StoreTransaction>>,
    seen_contexts: Mutex<Vec<PurchaseContext>>,
    finished: Mutex<Vec<String>>,
}

impl MockStore {
    fn for_buy(steps: &[StoreStep]) -> Self {
        let q = steps
            .iter()
            .map(|s| match s {
                StoreStep::Purchased { finish_token, evidence } => Ok(StorePurchase::Purchased(StoreTransaction {
                    finish_token: finish_token.clone(),
                    evidence: evidence.clone(),
                })),
                StoreStep::Cancelled => Ok(StorePurchase::Cancelled),
                StoreStep::Pending => Ok(StorePurchase::Pending),
                StoreStep::OfferUnavailable { message } => Err(StoreError::OfferUnavailable(message.clone())),
            })
            .collect();
        Self {
            steps: Mutex::new(q),
            restore_txs: Mutex::new(vec![]),
            seen_contexts: Mutex::new(vec![]),
            finished: Mutex::new(vec![]),
        }
    }

    fn for_restore(txs: Vec<StoreTransaction>) -> Self {
        Self {
            steps: Mutex::new(VecDeque::new()),
            restore_txs: Mutex::new(txs),
            seen_contexts: Mutex::new(vec![]),
            finished: Mutex::new(vec![]),
        }
    }
}

impl Store for MockStore {
    async fn purchase(&self, context: &PurchaseContext) -> Result<StorePurchase, StoreError> {
        self.seen_contexts.lock().unwrap().push(context.clone());
        self.steps
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(StoreError::Other("unexpected extra store.purchase call".into())))
    }

    async fn restore(&self) -> Result<Vec<StoreTransaction>, StoreError> {
        Ok(self.restore_txs.lock().unwrap().clone())
    }

    async fn entitlements(&self) -> Result<Vec<StoreTransaction>, StoreError> {
        Ok(self.restore_txs.lock().unwrap().clone())
    }

    async fn finish(&self, finish_token: &str) -> Result<(), StoreError> {
        self.finished.lock().unwrap().push(finish_token.to_owned());
        Ok(())
    }

    async fn manage_subscriptions(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

struct MockServer {
    context: Option<PurchaseContext>,
    submit_results: Mutex<VecDeque<Result<PurchaseResult, ForvalteError>>>,
    submit_requests: Mutex<Vec<(Option<String>, String)>>,
    submitted_evidence: Mutex<Vec<Evidence>>,
    entitlement_calls: Mutex<usize>,
}

impl MockServer {
    fn new(context: Option<PurchaseContext>, results: Vec<Result<PurchaseResult, ForvalteError>>) -> Self {
        Self {
            context,
            submit_results: Mutex::new(results.into()),
            submit_requests: Mutex::new(vec![]),
            submitted_evidence: Mutex::new(vec![]),
            entitlement_calls: Mutex::new(0),
        }
    }
}

impl AppServer for MockServer {
    async fn purchase_context(
        &self,
        _req: &PurchaseContextRequest,
        _key: &IdempotencyKey,
    ) -> Result<PurchaseContext, ForvalteError> {
        Ok(self.context.clone().expect("context fixture"))
    }

    async fn submit_purchase(
        &self,
        req: &PurchaseRequest,
        key: &IdempotencyKey,
    ) -> Result<PurchaseResult, ForvalteError> {
        self.submit_requests
            .lock()
            .unwrap()
            .push((req.purchase_context_id.clone(), key.as_str().to_owned()));
        self.submitted_evidence.lock().unwrap().push(req.evidence.clone());
        self.submit_results.lock().unwrap().pop_front().expect("submit fixture")
    }

    async fn submit_restore(
        &self,
        _req: &RestoreRequest,
        key: &IdempotencyKey,
    ) -> Result<PurchaseResult, ForvalteError> {
        self.submit_requests
            .lock()
            .unwrap()
            .push((None, key.as_str().to_owned()));
        self.submit_results.lock().unwrap().pop_front().expect("restore fixture")
    }

    async fn entitlement(&self) -> Result<Entitlement, ForvalteError> {
        *self.entitlement_calls.lock().unwrap() += 1;
        Ok(sample_entitlement())
    }
}

fn outcome_label(o: &FlowOutcome) -> &'static str {
    match o {
        FlowOutcome::Verified(_) => "verified",
        FlowOutcome::Cancelled => "cancelled",
        FlowOutcome::Pending => "pending",
        FlowOutcome::Refused { .. } => "refused",
        FlowOutcome::Retryable(_) => "retryable",
        FlowOutcome::StoreError(_) => "store_error",
    }
}

#[tokio::test]
async fn conforms_to_api_flow_vectors() {
    let raw = include_str!("../testdata/flow-vectors.json");
    let vectors: FlowVectors = serde_json::from_str(raw).expect("parse api/flow-vectors.json");
    assert!(!vectors.buy_cases.is_empty());
    assert!(!vectors.microsoft_buy_cases.is_empty());
    assert!(!vectors.restore_drain_cases.is_empty());

    for case in vectors.buy_cases.iter().chain(&vectors.microsoft_buy_cases) {
        let provider = match &case.context {
            PurchaseContext::Apple(_) => Provider::Apple,
            PurchaseContext::Google(_) => Provider::Google,
            PurchaseContext::Microsoft(_) => Provider::Microsoft,
        };
        let store = MockStore::for_buy(&case.store_steps);
        let submit_res = case.server_submit.as_ref().map(submit_to_result).into_iter().collect();
        let server = MockServer::new(Some(case.context.clone()), submit_res);
        let flow = PurchaseFlow::new(&store, &server, provider);

        let outcome = flow.buy(&case.offering_id, case.seats).await;
        assert_eq!(outcome_label(&outcome), case.expect.outcome, "case {}", case.name);

        let finished = store.finished.lock().unwrap();
        assert_eq!(!finished.is_empty(), case.expect.finish_called, "finishCalled mismatch in {}", case.name);
        if let Some(ref tok) = case.expect.finished_token {
            assert_eq!(finished.as_slice(), std::slice::from_ref(tok), "finishedToken mismatch in {}", case.name);
        }

        let seen = store.seen_contexts.lock().unwrap();
        assert_eq!(seen.len(), case.expect.store_purchase_calls, "storePurchaseCalls mismatch in {}", case.name);

        let submits = server.submit_requests.lock().unwrap();
        assert_eq!(submits.len(), case.expect.submit_calls, "submitCalls mismatch in {}", case.name);

        if let Some(sent_ctx_id) = case.expect.purchase_context_id_sent {
            assert_eq!(submits[0].0.is_some(), sent_ctx_id, "purchaseContextIdSent mismatch in {}", case.name);
        }
        if let PurchaseContext::Microsoft(ref m) = case.context {
            assert_eq!(submits[0].0.as_deref(), Some(m.id.as_str()), "microsoft purchaseContextId in {}", case.name);
            assert!(submits[0].1.starts_with("microsoft:"), "microsoft idempotency key in {}", case.name);
            let ev = &server.submitted_evidence.lock().unwrap()[0];
            let body = serde_json::to_value(MicrosoftTransactionRequest::from_evidence(ev, submits[0].0.clone()).expect("microsoft evidence")).unwrap();
            let Evidence::Microsoft { ref store_id, ref collections_id, .. } = *ev else { unreachable!() };
            assert_eq!(body, serde_json::json!({ "storeId": store_id, "collectionsId": collections_id, "purchaseContextId": m.id }), "transaction body in {}", case.name);
        }

        if let Some(ref expected_code) = case.expect.code {
            let actual_code = match &outcome {
                FlowOutcome::Refused { error, .. } | FlowOutcome::Retryable(error) => error.code.as_str(),
                other => panic!("expected error code in {}, got {other:?}", case.name),
            };
            assert_eq!(actual_code, expected_code, "error code mismatch in {}", case.name);
        }

        if let Some(offer_present) = case.expect.second_attempt_offer_id_present {
            let PurchaseContext::Google(ref g2) = seen[1] else {
                panic!("expected GoogleContext on second attempt in {}", case.name);
            };
            assert_eq!(g2.offer_id.is_some(), offer_present, "second attempt offerId in {}", case.name);
            if let Some(ref base) = case.expect.second_attempt_base_plan_id {
                assert_eq!(g2.base_plan_id.as_deref(), Some(base.as_str()), "basePlanId in {}", case.name);
            }
        }

        if let Some(ref expected_repl) = case.expect.expected_replacement {
            for ctx in seen.iter() {
                let PurchaseContext::Google(g) = ctx else { panic!("expected GoogleContext") };
                assert_eq!(g.replacement.as_ref(), Some(expected_repl), "replacement passthrough in {}", case.name);
            }
        }
    }

    for case in &vectors.restore_drain_cases {
        let txs: Vec<StoreTransaction> = case
            .transactions
            .iter()
            .map(|t| StoreTransaction {
                finish_token: t.finish_token.clone(),
                evidence: t.evidence.clone(),
            })
            .collect();
        let results: Vec<_> = case.transactions.iter().map(|t| submit_to_result(&t.server_submit)).collect();
        let store = MockStore::for_restore(txs);
        let server = MockServer::new(None, results);
        let flow = PurchaseFlow::new(&store, &server, case.provider.clone());

        let drain = flow.restore().await.expect("restore drain succeeds");
        let labels: Vec<&str> = drain.results.iter().map(outcome_label).collect();
        assert_eq!(labels, case.expect.outcomes, "drain outcomes in {}", case.name);
        assert_eq!(*store.finished.lock().unwrap(), case.expect.finished_tokens, "finished tokens in {}", case.name);
        assert_eq!(*server.entitlement_calls.lock().unwrap(), case.expect.entitlement_calls, "entitlement calls in {}", case.name);
        assert!(drain.entitlement.is_ok());
    }
}

#[test]
fn ekaa_payload_builds_expected_json_for_apple_google_and_finish() {
    let google_ctx = PurchaseContext::Google(forvalte::flow::GoogleContext {
        id: "ctx-1".into(),
        product_id: "hosted-seats-3".into(),
        base_plan_id: Some("monthly".into()),
        offer_id: Some("free-trial".into()),
        app_account_token: "acc-hash".into(),
        capacity: Some(3),
        replacement: Some(GoogleReplacement {
            old_purchase_token: "old-tok".into(),
            replacement_mode: "CHARGE_PRORATED_PRICE".into(),
        }),
    });
    let payload = ekaa_payload::purchase(&google_ctx);
    assert_eq!(ekaa_payload::CMD_PURCHASE, "billing:purchase");
    assert_eq!(ekaa_payload::CMD_FINISH, "billing:finish");
    assert_eq!(payload["productId"], "hosted-seats-3");
    assert_eq!(payload["appAccountToken"], "acc-hash");
    assert_eq!(payload["basePlanId"], "monthly");
    assert_eq!(payload["offerId"], "free-trial");
    assert_eq!(payload["oldPurchaseToken"], "old-tok");
    assert_eq!(payload["replacementMode"], "CHARGE_PRORATED_PRICE");

    assert_eq!(ekaa_payload::finish("tx-99"), serde_json::json!({"transactionId": "tx-99"}));
}

#[test]
fn idempotency_keys_are_deterministic_and_hide_raw_tokens() {
    let r1 = IdempotencyKey::random();
    let r2 = IdempotencyKey::random();
    assert_ne!(r1, r2);
    assert_eq!(r1.as_str().len(), 36);

    let secret_jws = "eyJhbGciOiJFUzI1NiJ9.secret-apple-jws.sig";
    let a1 = IdempotencyKey::for_apple_transaction(secret_jws);
    let a2 = IdempotencyKey::for_apple_transaction(secret_jws);
    assert_eq!(a1, a2);
    assert!(a1.as_str().starts_with("apple:"));
    assert_eq!(a1.as_str().len(), 6 + 64);
    assert!(!a1.as_str().contains("secret-apple-jws"));

    let secret_play = "secret-play-purchase-token";
    let g1 = IdempotencyKey::for_google_token(secret_play);
    let g2 = IdempotencyKey::for_google_token(secret_play);
    assert_eq!(g1, g2);
    assert!(g1.as_str().starts_with("google:"));
    assert_eq!(g1.as_str().len(), 7 + 64);
    assert!(!g1.as_str().contains(secret_play));
}

#[test]
fn ekaa_payload_builds_windows_purchase_with_service_tickets() {
    let ctx = PurchaseContext::Microsoft(MicrosoftContext {
        id: "ctx-ms".into(),
        product_id: "9NBLGGH4R315".into(),
        app_account_token: "acc-ms".into(),
        capacity: Some(1),
        collections_service_ticket: Some("col-ticket".into()),
        purchase_service_ticket: Some("pur-ticket".into()),
    });
    assert_eq!(
        ekaa_payload::purchase(&ctx),
        serde_json::json!({
            "productId": "9NBLGGH4R315", "appAccountToken": "acc-ms",
            "collectionsServiceTicket": "col-ticket", "purchaseServiceTicket": "pur-ticket"
        })
    );
    assert!(!format!("{ctx:?}").contains("ticket"));

    let parsed: PurchaseContext = serde_json::from_value(serde_json::json!({
        "provider": "microsoft", "id": "c", "productId": "p", "appAccountToken": "c", "collectionsServiceTicket": "t"
    }))
    .unwrap();
    let payload = ekaa_payload::purchase(&parsed);
    assert_eq!(payload["collectionsServiceTicket"], "t");
    assert!(payload.get("purchaseServiceTicket").is_none());
}

#[test]
fn microsoft_evidence_keys_and_license_exchange_bodies() {
    let ev = Evidence::Microsoft { store_id: "9N1".into(), collections_id: "secret-collections".into(), purchase_id: None };
    let k = IdempotencyKey::for_evidence(&ev);
    assert_eq!(k, IdempotencyKey::for_microsoft("9N1", "secret-collections", None));
    assert!(k.as_str().starts_with("microsoft:") && !k.as_str().contains("secret"));
    assert!(!format!("{ev:?}").contains("secret-collections"));

    let ms = forvalte::flow::ExchangeLicenseRequest { evidence: ev, label: Some("Desk".into()) };
    assert_eq!(serde_json::to_value(&ms).unwrap(), serde_json::json!({ "provider": "microsoft", "storeId": "9N1", "collectionsId": "secret-collections", "label": "Desk" }));
    let apple = forvalte::flow::ExchangeLicenseRequest { evidence: Evidence::Apple { signed_transaction: "jws".into() }, label: None };
    assert_eq!(serde_json::to_value(&apple).unwrap(), serde_json::json!({ "evidence": { "provider": "apple", "signedTransaction": "jws" } }));
}

#[test]
fn identify_offline_request_encodes_path_and_preserves_omitted_fields() {
    use forvalte::types::{IdentifiedCustomer, IdentifyRequest, identify_request};

    let empty = identify_request("org/user|1", IdentifyRequest::default());
    assert_eq!(empty.method, "PUT");
    assert_eq!(empty.path, "/v1/customers/org%2Fuser%7C1");
    assert_eq!(empty.url("https://api.forvalte.test/"), "https://api.forvalte.test/v1/customers/org%2Fuser%7C1");
    assert_eq!(empty.json_body().unwrap(), "{}");

    let name_only = IdentifyRequest::default().with_name("Ada").into_request("u1");
    assert_eq!(name_only.json_body().unwrap(), r#"{"name":"Ada"}"#);

    let clear = IdentifyRequest::default().with_name("").with_email("ada@example.test").into_request("u1");
    assert_eq!(clear.json_body().unwrap(), r#"{"name":"","email":"ada@example.test"}"#);

    let parsed: IdentifiedCustomer = serde_json::from_str(r#"{"id":"org/user|1"}"#).unwrap();
    assert_eq!(parsed.id, "org/user|1");
}
