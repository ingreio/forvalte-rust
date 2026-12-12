use std::{fmt, future::Future};
pub use crate::types::*;

#[derive(Clone, PartialEq, Eq)]
pub struct StoreTransaction { pub finish_token: String, pub evidence: Evidence }
impl fmt::Debug for StoreTransaction { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("StoreTransaction").field("finish_token", &"[REDACTED]").field("evidence", &self.evidence).finish() } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorePurchase { Purchased(StoreTransaction), Cancelled, Pending }
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError { OfferUnavailable(String), Other(String) }
impl fmt::Display for StoreError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for StoreError {}

pub trait Store: Send + Sync {
    fn purchase(&self, context: &PurchaseContext) -> impl Future<Output = Result<StorePurchase, StoreError>> + Send;
    fn restore(&self) -> impl Future<Output = Result<Vec<StoreTransaction>, StoreError>> + Send;
    fn entitlements(&self) -> impl Future<Output = Result<Vec<StoreTransaction>, StoreError>> + Send;
    fn finish(&self, finish_token: &str) -> impl Future<Output = Result<(), StoreError>> + Send;
    fn manage_subscriptions(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
}
pub trait AppServer: Send + Sync {
    fn purchase_context(&self, req: &PurchaseContextRequest, key: &IdempotencyKey) -> impl Future<Output = Result<PurchaseContext, ForvalteError>> + Send;
    fn submit_purchase(&self, req: &PurchaseRequest, key: &IdempotencyKey) -> impl Future<Output = Result<PurchaseResult, ForvalteError>> + Send;
    fn submit_restore(&self, req: &RestoreRequest, key: &IdempotencyKey) -> impl Future<Output = Result<PurchaseResult, ForvalteError>> + Send;
    fn entitlement(&self) -> impl Future<Output = Result<Entitlement, ForvalteError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowOutcome { Verified(Box<Entitlement>), Cancelled, Pending, Refused { error: ForvalteError, finished: bool }, Retryable(ForvalteError), StoreError(StoreError) }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainOutcome { pub results: Vec<FlowOutcome>, pub entitlement: Result<Entitlement, ForvalteError> }

pub struct PurchaseFlow<'a, S, A> { store: &'a S, server: &'a A, provider: Provider }
impl<'a, S: Store, A: AppServer> PurchaseFlow<'a, S, A> {
    pub fn new(store: &'a S, server: &'a A, provider: Provider) -> Self { Self { store, server, provider } }

    pub async fn buy(&self, offering_id: &str, seats: Option<u32>) -> FlowOutcome {
        let req = PurchaseContextRequest { offering_id: offering_id.to_owned(), provider: self.provider.clone(), quantity: seats };
        let ctx = match self.server.purchase_context(&req, &IdempotencyKey::random()).await {
            Ok(c) => c,
            Err(e) if e.is_retryable() => return FlowOutcome::Retryable(e),
            Err(e) => return FlowOutcome::Refused { error: e, finished: false },
        };
        let res = match self.store.purchase(&ctx).await {
            Err(StoreError::OfferUnavailable(msg)) => match &ctx {
                PurchaseContext::Google(g) if g.offer_id.is_some() => {
                    let mut fb = g.clone(); fb.offer_id = None;
                    self.store.purchase(&PurchaseContext::Google(fb)).await
                }
                _ => Err(StoreError::OfferUnavailable(msg)),
            },
            other => other,
        };
        let tx = match res {
            Ok(StorePurchase::Purchased(tx)) => tx,
            Ok(StorePurchase::Cancelled) => return FlowOutcome::Cancelled,
            Ok(StorePurchase::Pending) => return FlowOutcome::Pending,
            Err(e) => return FlowOutcome::StoreError(e),
        };
        let purchase_context_id = match &ctx { PurchaseContext::Google(_) => None, other => Some(other.id().to_owned()) };
        let submit = PurchaseRequest { purchase_context_id, evidence: tx.evidence.clone() };
        self.handle_submit(&tx.finish_token, self.server.submit_purchase(&submit, &IdempotencyKey::for_evidence(&tx.evidence)).await).await
    }

    pub async fn restore(&self) -> Result<DrainOutcome, StoreError> { Ok(self.drain(&self.store.restore().await?).await) }

    pub async fn drain(&self, transactions: &[StoreTransaction]) -> DrainOutcome {
        let mut results = Vec::with_capacity(transactions.len());
        for tx in transactions {
            let req = RestoreRequest { evidence: tx.evidence.clone() };
            results.push(self.handle_submit(&tx.finish_token, self.server.submit_restore(&req, &IdempotencyKey::for_evidence(&tx.evidence)).await).await);
        }
        DrainOutcome { results, entitlement: self.server.entitlement().await }
    }

    async fn handle_submit(&self, token: &str, res: Result<PurchaseResult, ForvalteError>) -> FlowOutcome {
        match res {
            Ok(v) => { let _ = self.store.finish(token).await; FlowOutcome::Verified(Box::new(v.entitlement)) }
            Err(e) if e.should_finish() => { let _ = self.store.finish(token).await; FlowOutcome::Refused { error: e, finished: true } }
            Err(e) if e.is_retryable() => FlowOutcome::Retryable(e),
            Err(e) => FlowOutcome::Refused { error: e, finished: false },
        }
    }
}

pub mod ekaa_payload {
    use serde_json::{Map, Value, json};
    use crate::types::PurchaseContext;
    pub const CMD_PURCHASE: &str = "billing:purchase";
    pub const CMD_FINISH: &str = "billing:finish";
    pub fn purchase(ctx: &PurchaseContext) -> Value {
        let mut m = Map::from_iter([("productId".into(), json!(ctx.product_id())), ("appAccountToken".into(), json!(ctx.app_account_token()))]);
        if let PurchaseContext::Microsoft(c) = ctx {
            if let Some(ref t) = c.collections_service_ticket { m.insert("collectionsServiceTicket".into(), json!(t)); }
            if let Some(ref t) = c.purchase_service_ticket { m.insert("purchaseServiceTicket".into(), json!(t)); }
        }
        if let PurchaseContext::Google(g) = ctx {
            if let Some(ref b) = g.base_plan_id { m.insert("basePlanId".into(), json!(b)); }
            if let Some(ref o) = g.offer_id { m.insert("offerId".into(), json!(o)); }
            if let Some(ref r) = g.replacement {
                m.insert("oldPurchaseToken".into(), json!(r.old_purchase_token));
                m.insert("replacementMode".into(), json!(r.replacement_mode));
            }
        }
        Value::Object(m)
    }
    pub fn finish(transaction_id: &str) -> Value { json!({ "transactionId": transaction_id }) }
}
