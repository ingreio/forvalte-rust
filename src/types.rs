use std::collections::BTreeMap;
use std::fmt::{self, Write};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use crate::PublicKeyEntry;

macro_rules! open_enum {
    ($name:ident { $($v:ident => $w:literal),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name { $($v,)* Unknown(String) }
        impl $name { pub fn as_str(&self) -> &str { match self { $(Self::$v => $w,)* Self::Unknown(s) => s } } }
        impl From<String> for $name { fn from(s: String) -> Self { match s.as_str() { $($w => Self::$v,)* _ => Self::Unknown(s) } } }
        impl Serialize for $name { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(self.as_str()) } }
        impl<'de> Deserialize<'de> for $name { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { Ok(Self::from(String::deserialize(d)?)) } }
    };
}
macro_rules! dto {
    ($(pub struct $n:ident { $($f:tt)* })*) => {$(
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $n { $($f)* }
    )*};
}

open_enum!(Provider { Stripe => "stripe", Apple => "apple", Google => "google", Microsoft => "microsoft", Paypal => "paypal", Polar => "polar", Paddle => "paddle", Square => "square" });
open_enum!(Status { Trialing => "trialing", Active => "active", Ending => "ending", Grace => "grace", Inactive => "inactive" });
open_enum!(NextAction { Purchase => "purchase", ChangeCapacity => "change_capacity", ChangePlan => "change_plan", Restore => "restore", Manage => "manage", Retry => "retry", Finish => "finish" });
open_enum!(ErrorCode {
    InvalidRequest => "invalid_request", InvalidQuantity => "invalid_quantity", InvalidEvidence => "invalid_evidence",
    InvalidNotification => "invalid_notification", InvalidReturnUrl => "invalid_return_url", Unauthenticated => "unauthenticated",
    PaymentRequired => "payment_required", IdempotencyConflict => "idempotency_conflict",
    PurchaseOwnedByAnotherCustomer => "purchase_owned_by_another_customer", PurchaseUnbound => "purchase_unbound",
    PurchaseNotEligible => "purchase_not_eligible", AlreadyOwned => "already_owned", CheckoutFailed => "checkout_failed",
    PurchasePending => "purchase_pending", OtherProviderActive => "other_provider_active", AlreadySubscribed => "already_subscribed",
    NoManageableSubscription => "no_manageable_subscription", ApprovalRequired => "approval_required", BillingConflict => "billing_conflict",
    ProviderUnavailable => "provider_unavailable", StorageUnavailable => "storage_unavailable",
    WebhookUnconfigured => "webhook_unconfigured", PlanSessionsUnconfigured => "plan_sessions_unconfigured",
    PlanSessionEnded => "plan_session_ended", NoPlanChoice => "no_plan_choice",
});
impl ErrorCode {
    pub fn should_finish(&self) -> bool { matches!(self, Self::PurchaseOwnedByAnotherCustomer | Self::PurchaseUnbound | Self::PurchaseNotEligible) }
    pub fn is_retryable(&self) -> bool { matches!(self, Self::ProviderUnavailable | Self::StorageUnavailable) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForvalteError { pub status: u16, pub code: ErrorCode, pub message: String, pub request_id: String, pub next_action: Option<NextAction> }
impl ForvalteError {
    pub fn transport(msg: impl Into<String>) -> Self { Self { status: 0, code: ErrorCode::Unknown("network_error".into()), message: msg.into(), request_id: String::new(), next_action: Some(NextAction::Retry) } }
    pub fn should_finish(&self) -> bool { self.code.should_finish() }
    pub fn is_retryable(&self) -> bool { self.status == 0 || self.status == 503 || self.code.is_retryable() }
}
impl fmt::Display for ForvalteError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "forvalte {} ({}): {}", self.status, self.code.as_str(), self.message) } }
impl std::error::Error for ForvalteError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey(String);
impl IdempotencyKey {
    pub fn new(key: impl Into<String>) -> Self { Self(key.into()) }
    pub fn as_str(&self) -> &str { &self.0 }
    pub fn random() -> Self {
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).expect("OS RNG unavailable");
        b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
        let h = hex_bytes(&b);
        Self(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
    }
    pub fn for_apple_transaction(jws: &str) -> Self { Self(format!("apple:{}", hex_bytes(&Sha256::digest(jws.as_bytes())))) }
    pub fn for_google_token(token: &str) -> Self { Self(format!("google:{}", hex_bytes(&Sha256::digest(token.as_bytes())))) }
    pub fn for_microsoft(store_id: &str, collections_id: &str, purchase_id: Option<&str>) -> Self {
        Self(format!("microsoft:{}", hex_bytes(&Sha256::digest(format!("{store_id}\0{collections_id}\0{}", purchase_id.unwrap_or("")).as_bytes()))))
    }
    pub fn for_evidence(ev: &Evidence) -> Self {
        match ev {
            Evidence::Apple { signed_transaction } => Self::for_apple_transaction(signed_transaction),
            Evidence::Google { purchase_token } => Self::for_google_token(purchase_token),
            Evidence::Microsoft { store_id, collections_id, purchase_id } => Self::for_microsoft(store_id, collections_id, purchase_id.as_deref()),
        }
    }
}
impl fmt::Display for IdempotencyKey { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) } }
fn hex_bytes(bytes: &[u8]) -> String { bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut a, b| { let _ = write!(a, "{b:02x}"); a }) }

pub fn escape_path_segment(segment: &str) -> String {
    segment.bytes().fold(String::with_capacity(segment.len()), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { out.push(b as char); } else { let _ = write!(out, "%{b:02X}"); }
        out
    })
}

/// Body for `PUT /v1/customers/{customerId}`. `None` preserves stored metadata; `Some("")` clears it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentifyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub email: Option<String>,
}
impl IdentifyRequest {
    pub fn with_name(mut self, name: impl Into<String>) -> Self { self.name = Some(name.into()); self }
    pub fn with_email(mut self, email: impl Into<String>) -> Self { self.email = Some(email.into()); self }
    pub fn into_request(self, customer_id: &str) -> OfflineRequest<Self> { identify_request(customer_id, self) }
}

/// Offline HTTP request specification for custom transports (no `Idempotency-Key` required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineRequest<B> { pub method: &'static str, pub path: String, pub body: B }
impl<B: Serialize> OfflineRequest<B> {
    pub fn url(&self, base_url: &str) -> String { format!("{}{}", base_url.trim_end_matches('/'), self.path) }
    pub fn json_body(&self) -> Result<String, serde_json::Error> { serde_json::to_string(&self.body) }
}
pub fn identify_request(customer_id: &str, body: IdentifyRequest) -> OfflineRequest<IdentifyRequest> {
    OfflineRequest { method: "PUT", path: format!("/v1/customers/{}", escape_path_segment(customer_id)), body }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum PurchaseContext { Apple(AppleContext), Google(GoogleContext), Microsoft(MicrosoftContext) }
impl PurchaseContext {
    pub fn id(&self) -> &str { match self { Self::Apple(c) => &c.id, Self::Google(c) => &c.id, Self::Microsoft(c) => &c.id } }
    pub fn product_id(&self) -> &str { match self { Self::Apple(c) => &c.product_id, Self::Google(c) => &c.product_id, Self::Microsoft(c) => &c.product_id } }
    pub fn app_account_token(&self) -> &str { match self { Self::Apple(c) => &c.app_account_token, Self::Google(c) => &c.app_account_token, Self::Microsoft(c) => &c.app_account_token } }
}

/// Microsoft Store context. The service tickets are short-lived Microsoft credentials for the Windows client.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftContext {
    pub id: String, pub product_id: String, pub app_account_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub collections_service_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub purchase_service_ticket: Option<String>,
}
impl fmt::Debug for MicrosoftContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicrosoftContext").field("id", &self.id).field("product_id", &self.product_id).field("capacity", &self.capacity).finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoogleReplacement { pub old_purchase_token: String, pub replacement_mode: String }
impl fmt::Debug for GoogleReplacement { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("GoogleReplacement").field("old_purchase_token", &"[REDACTED]").field("replacement_mode", &self.replacement_mode).finish() } }

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum Evidence {
    Apple { #[serde(rename = "signedTransaction")] signed_transaction: String },
    Google { #[serde(rename = "purchaseToken")] purchase_token: String },
    #[serde(rename_all = "camelCase")]
    Microsoft { store_id: String, collections_id: String, #[serde(default, skip_serializing_if = "Option::is_none")] purchase_id: Option<String> },
}
impl fmt::Debug for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Apple { .. } => f.debug_struct("Evidence::Apple").field("signed_transaction", &"[REDACTED]").finish(),
            Self::Google { .. } => f.debug_struct("Evidence::Google").field("purchase_token", &"[REDACTED]").finish(),
            Self::Microsoft { store_id, .. } => f.debug_struct("Evidence::Microsoft").field("store_id", store_id).field("collections_id", &"[REDACTED]").finish_non_exhaustive(),
        }
    }
}

/// Body for `POST /v1/apps/{app}/licenses/exchange`. Microsoft evidence is sent flat; Apple and Google nest it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeLicenseRequest { pub evidence: Evidence, pub label: Option<String> }
impl Serialize for ExchangeLicenseRequest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut body = match &self.evidence {
            Evidence::Microsoft { .. } => serde_json::to_value(&self.evidence).map_err(serde::ser::Error::custom)?,
            ev => serde_json::json!({ "evidence": ev }),
        };
        if let Some(l) = &self.label { body["label"] = l.as_str().into(); }
        body.serialize(s)
    }
}

/// Body for `POST /v1/customers/{id}/microsoft/transactions`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftTransactionRequest {
    pub store_id: String, pub collections_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub purchase_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub purchase_context_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub tracking_id: Option<String>,
}
impl fmt::Debug for MicrosoftTransactionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("MicrosoftTransactionRequest").field("store_id", &self.store_id).field("collections_id", &"[REDACTED]").finish_non_exhaustive() }
}
impl MicrosoftTransactionRequest {
    /// Converts flow evidence; `None` when the evidence is not from the Microsoft Store.
    pub fn from_evidence(ev: &Evidence, purchase_context_id: Option<String>) -> Option<Self> {
        let Evidence::Microsoft { store_id, collections_id, purchase_id } = ev else { return None };
        Some(Self { store_id: store_id.clone(), collections_id: collections_id.clone(), purchase_id: purchase_id.clone(), purchase_context_id, tracking_id: None })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Link { pub provider: Provider, pub url: String }
impl fmt::Debug for Link { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("Link").field("provider", &self.provider).field("url", &"[REDACTED]").finish() } }

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedLicense { pub license: String, #[serde(default)] pub license_key: Option<String>, #[serde(default)] pub id: Option<String>, #[serde(default)] pub expires_at: Option<String> }
impl fmt::Debug for IssuedLicense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedLicense").field("id", &self.id).field("expires_at", &self.expires_at).field("license_key", &self.license_key.as_ref().map(|_| "[REDACTED]")).finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectLicense {
    pub id: String,
    pub key_id: String,
    pub license: String,
    pub license_key: Option<String>,
    pub expires_at: Option<String>,
}

impl fmt::Debug for DirectLicense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectLicense").field("id", &self.id).field("key_id", &self.key_id).finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshLicenseRequest { pub license_key: String }
impl fmt::Debug for RefreshLicenseRequest { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("RefreshLicenseRequest").field("license_key", &"[REDACTED]").finish() } }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum ProviderMapping {
    #[serde(rename_all = "camelCase")]
    Stripe { price_id: String, quantity_mode: String, currency: String, #[serde(default)] pricing_mode: Option<String>, #[serde(default)] unit_amount: Option<u64>, #[serde(default)] maximum_quantity: Option<u32>, #[serde(default)] amounts: Vec<StripeAmount> },
    #[serde(rename_all = "camelCase")]
    Apple { product_id: String, quantity_mode: String, #[serde(default)] capacity: Option<u32> },
    #[serde(rename_all = "camelCase")]
    Google { product_id: String, base_plan_id: String, #[serde(default)] trial_offer_id: Option<String>, quantity_mode: String, #[serde(default)] capacity: Option<u32> },
    #[serde(other)]
    Unknown,
}

dto! {
    pub struct AppleContext { pub id: String, pub product_id: String, pub app_account_token: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub capacity: Option<u32> }
    pub struct GoogleContext {
        pub id: String, pub product_id: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub base_plan_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] pub offer_id: Option<String>, pub app_account_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] pub capacity: Option<u32>, #[serde(default, skip_serializing_if = "Option::is_none")] pub replacement: Option<GoogleReplacement>,
    }
    pub struct PurchaseContextRequest { pub offering_id: String, pub provider: Provider, #[serde(default, skip_serializing_if = "Option::is_none")] pub quantity: Option<u32> }
    pub struct PurchaseRequest { #[serde(default, skip_serializing_if = "Option::is_none")] pub purchase_context_id: Option<String>, pub evidence: Evidence }
    pub struct RestoreRequest { pub evidence: Evidence }
    pub struct PurchaseResult { pub state: String, pub entitlement: Entitlement }
    pub struct CheckoutRequest { pub offering_id: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub quantity: Option<u32>, #[serde(default, skip_serializing_if = "Option::is_none")] pub email: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub provider: Option<Provider> }
    pub struct SeatsRequest { pub subscription_id: String, pub quantity: u32 }
    pub struct PlanChangeRequest { pub subscription_id: String, pub offering_id: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub quantity: Option<u32> }
    pub struct StoreBillingWarning { pub provider: Provider, pub access_until: String, pub will_renew: bool, pub manage: String }
    pub struct CustomerRelease { pub released: bool, #[serde(default)] pub still_billed_by_store: Vec<StoreBillingWarning>, #[serde(default)] pub purchases_retained: u32 }
    pub struct IdentifiedCustomer { pub id: String }
    pub struct SubscriptionSource {
        pub id: String, pub provider: Provider, pub status: Status, pub provider_status: String, pub plan_id: Option<String>,
        pub access_until: Option<String>, pub verified_at: String, pub capacity: u32, pub offering_id: Option<String>,
        pub interval: Option<String>, pub will_renew: bool, pub renews_at: Option<String>, pub capacity_at_renewal: Option<u32>,
        pub offering_id_at_renewal: Option<String>, pub interval_at_renewal: Option<String>, pub trial_ends_at: Option<String>, pub manage: String,
    }
    pub struct EntitlementAccess {
        pub active: bool, pub status: Status, pub plan_id: Option<String>, pub offering_id: Option<String>, pub interval: Option<String>,
        pub capacity: Option<u32>, pub capacity_at_renewal: Option<u32>, pub access_until: Option<String>, pub renews_at: Option<String>,
        pub will_renew: bool, pub provider: Option<Provider>, pub manage: Option<String>,
    }
    pub struct OneTimePurchase { pub id: String, pub provider: Provider, pub plan_id: String, pub offering_id: String, pub status: Status, pub verified_at: String }
    pub struct Entitlement {
        pub plan: String, pub status: Status, #[serde(default)] pub grants: BTreeMap<String, bool>, #[serde(default)] pub entitlements: BTreeMap<String, EntitlementAccess>,
        pub ends_at: Option<String>, #[serde(default)] pub purchases: Vec<OneTimePurchase>, #[serde(default)] pub subscriptions: Vec<SubscriptionSource>,
        #[serde(default)] pub capacity: u32, pub access_until: Option<String>, pub offering_id: Option<String>, pub interval: Option<String>,
        pub offering_id_at_renewal: Option<String>, pub interval_at_renewal: Option<String>, pub provider: Option<Provider>, pub renews_at: Option<String>,
        #[serde(default)] pub will_renew: bool, pub manage: Option<String>, #[serde(default)] pub provisional: bool, #[serde(default)] pub trial_eligible: bool,
        pub capacity_at_renewal: Option<u32>, #[serde(default)] pub next_actions: Vec<NextAction>, #[serde(default)] pub environment: Option<String>,
    }
    pub struct CapacityRange { pub min: u32, pub max: Option<u32> }
    pub struct StripeAmount { pub capacity: u32, pub amount: u64 }
    pub struct Offering {
        pub id: String, pub active: bool, pub plan: String, pub plan_id: String, #[serde(default)] pub entitlements: Vec<String>,
        #[serde(default)] pub grants: BTreeMap<String, bool>, pub interval: String, #[serde(default)] pub trial_days: u32,
        #[serde(default)] pub providers: Vec<ProviderMapping>, #[serde(default)] pub capacity: Option<CapacityRange>,
        #[serde(default)] pub unit_price: Option<u64>, #[serde(default)] pub currency: Option<String>,
    }
    pub struct Offerings { pub offerings: Vec<Offering> }
    pub struct IssueLicenseRequest { #[serde(default, skip_serializing_if = "Option::is_none")] pub plan_id: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub label: Option<String> }
    pub struct IssueDirectLicenseRequest {
        pub plan_id: String,
        #[serde(skip_serializing_if = "Option::is_none")] pub customer_id: Option<String>,
        #[serde(flatten)] pub changes: LicenseChanges,
    }
    pub struct LicenseChanges {
        #[serde(skip_serializing_if = "Option::is_none")] pub expires_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] pub capacity: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")] pub label: Option<String>,
    }
    pub struct RevokedLicense { pub id: String, pub revoked: bool }
    pub struct RefreshedLicense { pub license: String, #[serde(default)] pub expires_at: Option<String> }
    pub struct LicenseKeysResponse { pub keys: Vec<PublicKeyEntry> }
}
