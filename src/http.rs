use std::fmt;
use reqwest::Method;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
pub use crate::types::escape_path_segment;
use crate::types::*;

const USER_AGENT: &str = concat!("forvalte-rust/", env!("CARGO_PKG_VERSION"));

#[derive(Clone)]
pub struct Client { base_url: String, api_key: String, user_token: Option<String>, http: reqwest::Client }
impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("base_url", &self.base_url).field("api_key", &"[REDACTED]").field("has_user_token", &self.user_token.is_some()).finish()
    }
}

#[derive(Deserialize)]
struct ErrEnv { error: ErrBody }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrBody { code: ErrorCode, message: String, #[serde(default)] request_id: String, #[serde(default)] next_action: Option<NextAction> }

impl Client {
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        let http = reqwest::Client::builder().use_rustls_tls().user_agent(USER_AGENT).build().expect("failed to build reqwest rustls client");
        Self::with_client(base_url, api_key, http)
    }
    pub fn with_client(base_url: impl Into<String>, api_key: impl Into<String>, http: reqwest::Client) -> Self {
        Self { base_url: base_url.into().trim_end_matches('/').to_owned(), api_key: api_key.into(), user_token: None, http }
    }
    /// Sends `X-Forvalte-User-Token` so a publishable key acts for one signed-in user.
    pub fn with_user_token(mut self, user_token: impl Into<String>) -> Self { self.user_token = Some(user_token.into()); self }
    fn cpath(&self, id: &str, suffix: &str) -> String { format!("{}/v1/customers/{}{suffix}", self.base_url, escape_path_segment(id)) }

    async fn send<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self, method: Method, url: String, auth: bool, key: Option<&IdempotencyKey>, body: Option<&B>,
    ) -> Result<R, ForvalteError> {
        let mut req = self.http.request(method, url).header(reqwest::header::USER_AGENT, USER_AGENT);
        if auth {
            req = req.bearer_auth(&self.api_key);
            if let Some(tok) = &self.user_token { req = req.header("X-Forvalte-User-Token", tok); }
        }
        if let Some(k) = key { req = req.header("Idempotency-Key", k.as_str()); }
        if let Some(b) = body { req = req.json(b); }
        let resp = req.send().await.map_err(|e| ForvalteError::transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let req_id = resp.headers().get("x-request-id").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
        let bytes = resp.bytes().await.map_err(|e| ForvalteError::transport(e.to_string()))?;
        if (200..300).contains(&status) {
            return serde_json::from_slice(&bytes).map_err(|e| ForvalteError { status, code: ErrorCode::Unknown("decode_error".into()), message: e.to_string(), request_id: req_id, next_action: None });
        }
        if let Ok(env) = serde_json::from_slice::<ErrEnv>(&bytes) {
            return Err(ForvalteError { status, code: env.error.code, message: env.error.message, request_id: if env.error.request_id.is_empty() { req_id } else { env.error.request_id }, next_action: env.error.next_action });
        }
        Err(ForvalteError { status, code: ErrorCode::Unknown(format!("http_{status}")), message: String::from_utf8_lossy(&bytes).into_owned(), request_id: req_id, next_action: (status == 503).then_some(NextAction::Retry) })
    }

    pub async fn offerings(&self) -> Result<Offerings, ForvalteError> { self.send::<(), _>(Method::GET, format!("{}/v1/offerings", self.base_url), true, None, None).await }
    pub async fn identify(&self, cid: &str, req: &IdentifyRequest) -> Result<IdentifiedCustomer, ForvalteError> { self.send(Method::PUT, self.cpath(cid, ""), true, None, Some(req)).await }
    pub async fn entitlement(&self, cid: &str) -> Result<Entitlement, ForvalteError> { self.send::<(), _>(Method::GET, self.cpath(cid, "/entitlement"), true, None, None).await }
    pub async fn purchase_context(&self, cid: &str, req: &PurchaseContextRequest, key: &IdempotencyKey) -> Result<PurchaseContext, ForvalteError> { self.send(Method::POST, self.cpath(cid, "/purchase-contexts"), true, Some(key), Some(req)).await }
    /// Microsoft Store evidence goes to its own transactions endpoint.
    pub async fn submit_purchase(&self, cid: &str, req: &PurchaseRequest, key: &IdempotencyKey) -> Result<PurchaseResult, ForvalteError> {
        match MicrosoftTransactionRequest::from_evidence(&req.evidence, req.purchase_context_id.clone()) {
            Some(ms) => self.submit_microsoft_transaction(cid, &ms, key).await,
            None => self.send(Method::POST, self.cpath(cid, "/purchases"), true, Some(key), Some(req)).await,
        }
    }
    pub async fn submit_restore(&self, cid: &str, req: &RestoreRequest, key: &IdempotencyKey) -> Result<PurchaseResult, ForvalteError> {
        match MicrosoftTransactionRequest::from_evidence(&req.evidence, None) {
            Some(ms) => self.submit_microsoft_transaction(cid, &ms, key).await,
            None => self.send(Method::POST, self.cpath(cid, "/restores"), true, Some(key), Some(req)).await,
        }
    }
    pub async fn submit_microsoft_transaction(&self, cid: &str, req: &MicrosoftTransactionRequest, key: &IdempotencyKey) -> Result<PurchaseResult, ForvalteError> { self.send(Method::POST, self.cpath(cid, "/microsoft/transactions"), true, Some(key), Some(req)).await }
    pub async fn exchange_license(&self, app: &str, req: &ExchangeLicenseRequest) -> Result<IssuedLicense, ForvalteError> { self.send(Method::POST, format!("{}/v1/apps/{}/licenses/exchange", self.base_url, escape_path_segment(app)), false, None, Some(req)).await }
    pub async fn checkout(&self, cid: &str, req: &CheckoutRequest, key: &IdempotencyKey) -> Result<Link, ForvalteError> { self.send(Method::POST, self.cpath(cid, "/checkout"), true, Some(key), Some(req)).await }
    pub async fn portal(&self, cid: &str, key: &IdempotencyKey) -> Result<Link, ForvalteError> { self.send(Method::POST, self.cpath(cid, "/portal"), true, Some(key), Some(&serde_json::json!({}))).await }
    pub async fn seats(&self, cid: &str, req: &SeatsRequest, key: &IdempotencyKey) -> Result<Entitlement, ForvalteError> { self.send(Method::PUT, self.cpath(cid, "/seats"), true, Some(key), Some(req)).await }
    pub async fn update_plan(&self, cid: &str, req: &PlanChangeRequest, key: &IdempotencyKey) -> Result<Entitlement, ForvalteError> { self.send(Method::PUT, self.cpath(cid, "/plan"), true, Some(key), Some(req)).await }
    pub async fn issue_license(&self, cid: &str, req: &IssueLicenseRequest, key: &IdempotencyKey) -> Result<IssuedLicense, ForvalteError> { self.send(Method::POST, self.cpath(cid, "/licenses"), true, Some(key), Some(req)).await }
    pub async fn issue_direct_license(&self, req: &IssueDirectLicenseRequest, key: &IdempotencyKey) -> Result<DirectLicense, ForvalteError> {
        self.send(Method::POST, format!("{}/v1/licenses", self.base_url), true, Some(key), Some(req)).await
    }
    pub async fn extend_license(&self, id: &str, changes: &LicenseChanges) -> Result<DirectLicense, ForvalteError> {
        self.send(Method::PATCH, format!("{}/v1/licenses/{}", self.base_url, escape_path_segment(id)), true, None, Some(changes)).await
    }
    pub async fn revoke_license(&self, id: &str) -> Result<RevokedLicense, ForvalteError> {
        self.send::<(), _>(Method::DELETE, format!("{}/v1/licenses/{}", self.base_url, escape_path_segment(id)), true, None, None).await
    }
    pub async fn refresh_license(&self, app: &str, req: &RefreshLicenseRequest) -> Result<RefreshedLicense, ForvalteError> { self.send(Method::POST, format!("{}/v1/apps/{}/licenses/refresh", self.base_url, escape_path_segment(app)), false, None, Some(req)).await }
    pub async fn license_keys(&self, app: &str) -> Result<LicenseKeysResponse, ForvalteError> { self.send::<(), _>(Method::GET, format!("{}/v1/apps/{}/license-keys", self.base_url, escape_path_segment(app)), false, None, None).await }
    pub async fn release(&self, cid: &str, key: &IdempotencyKey) -> Result<CustomerRelease, ForvalteError> { self.send::<(), _>(Method::DELETE, self.cpath(cid, ""), true, Some(key), None).await }
}
