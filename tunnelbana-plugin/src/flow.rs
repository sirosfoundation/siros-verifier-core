//! Shared flow state and atomic wallet-response replay protection.
//!
//! A record is both the presentation flow and its replay tombstone. Terminal
//! results are sealed by the caller; storage implementations never see verified
//! attributes or the wallet-response private key in plaintext.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub const FLOW_SCHEMA_VERSION: u32 = 1;
pub const FLOW_RETENTION_GRACE_SECS: i64 = 900;
/// Upper bound on one flow-store write (the MongoDB operation timeout),
/// reserved at the end of every processing lease so the single terminal
/// write fits while the claim is still held.
pub const FLOW_STORE_WRITE_BOUND_SECS: i64 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Outcome {
    Pending,
    Processing(String),
    Done(String),
    Failed(String),
    Collected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    #[serde(rename = "_id")]
    pub id: String,
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jar: String,
    /// The response-decryption key exists only inside this sealed session.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sealed_session: String,
    pub expires_at: i64,
    /// Absolute retention deadline for terminal results and replay tombstones.
    pub retain_until: i64,
    /// Deadline of the in-flight response-processing lease. Zero means no
    /// lease is held. Once the deadline passes the slot may be re-claimed by
    /// a wallet retry, so a runner that dies mid-processing cannot strand the
    /// flow. Replay protection and one-time collection are unaffected.
    #[serde(default)]
    pub lease_until: i64,
    pub requester: Option<String>,
    pub attribute_map: BTreeMap<String, String>,
    pub subject_pointer: String,
    pub outcome: Outcome,
    /// The bounded, client-safe reason a terminal outcome failed, shown on
    /// the verifier's result page and in `/status`; empty when the refusal
    /// carries no reason and for flows persisted before the field existed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failure_description: String,
    /// The one-time OpenID4VP §14.2 Response Code (issue #84): minted when
    /// the wallet's presentation result is persisted, returned to the wallet
    /// in the `direct_post` answer's `redirect_uri`, and required from the
    /// completing browser. It binds the completion to the wallet that
    /// actually presented — the flow's cookie alone no longer collects.
    /// Empty while the flow is open and for flows persisted before the
    /// field existed. Not cleared by `clear_secrets`: the code must survive
    /// the terminal write, and the flow record never leaves the store.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_code: String,
    /// The V-15 request consumption (issue #163): `request_uri` is
    /// retrievable ONCE. The first successful serve records the served
    /// artifact and its time; a retrying wallet within the grace
    /// window receives the identical bytes (idempotent — a transport
    /// retry must not restart the flow), and every later fetch refuses.
    /// `None` while the flow is open and unconsumed, and for flows
    /// persisted before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_consumed: Option<ConsumedRequest>,
}

/// The recorded first serve of a flow's request object (V-15, issue #163).
/// For the POST path (`request_uri_method = "post"`), the `wallet_nonce`
/// keys the idempotent retry: the same nonce within the grace window
/// re-receives the same re-signed JAR; a different nonce refuses.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsumedRequest {
    pub at: i64,
    /// The wallet_nonce the re-signed JAR carries; `None` for the GET
    /// path (the stored JAR served verbatim).
    pub wallet_nonce: Option<String>,
    /// The exact bytes served — the idempotent retry's body.
    pub jar: String,
}

impl Flow {
    pub fn expired(&self, now: i64) -> bool {
        matches!(self.outcome, Outcome::Pending) && now >= self.expires_at
    }

    pub fn retained(&self, now: i64) -> bool {
        now < self.retain_until
    }

    fn clear_secrets(&mut self) {
        self.jar.clear();
        self.sealed_session.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalOutcome {
    Done(String),
    /// `code` is the stable machine refusal for the API and logs; `description`
    /// is the bounded, client-safe reason the verifier's result page shows.
    Failed {
        code: String,
        description: String,
    },
}

impl From<TerminalOutcome> for Outcome {
    fn from(value: TerminalOutcome) -> Self {
        match value {
            TerminalOutcome::Done(result) => Self::Done(result),
            TerminalOutcome::Failed { code, .. } => Self::Failed(code),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimResult {
    // Boxed: the claimed flow is far larger than the refusal variants, and a
    // claim is returned once per wallet response, not on any hot path.
    Claimed(Box<Flow>),
    Unknown,
    Expired,
    Replay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishResult {
    Finished,
    Conflict,
}

impl ConsumedRequest {
    /// The shared judgment on a recorded serve against a new fetch
    /// (V-15, issue #163): within the grace window AND (for the POST
    /// path) the same wallet_nonce, the retry re-receives the recorded
    /// bytes; otherwise the request_uri is spent. Both stores call this
    /// — one rule, two persistence layers.
    pub fn replay(&self, now: i64, grace_secs: i64) -> Option<&ConsumedRequest> {
        let within_grace = now - self.at <= grace_secs;
        if within_grace {
            Some(self)
        } else {
            None
        }
    }

    /// The nonce agreement: the GET path (None) retries the GET; the
    /// POST path retries the same nonce. A method or nonce change is a
    /// different wallet — Gone.
    pub fn same_fetch(&self, nonce: Option<&str>) -> bool {
        match (&self.wallet_nonce, nonce) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

/// The V-15 request-consumption result (issue #163).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeRequestResult {
    /// The flow was open and unconsumed: the caller serves its artifact
    /// (which the store just recorded). Boxed: the claimed flow is far
    /// larger than the refusal variants, matching `Claimed(Box<Flow>)`.
    First(Box<Flow>),
    /// A serve already happened: within the grace window and (for the
    /// POST path) with the same wallet_nonce, the identical bytes are
    /// re-served — a transport retry must not restart the flow.
    Replay(ConsumedRequest),
    /// The grace window passed: the request_uri is spent, later fetches
    /// refuse.
    Gone,
    Unknown,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectResult {
    Unknown,
    Pending,
    Expired,
    Done(String),
    /// A done flow whose stored Response Code the requester did not present
    /// (missing or mismatched — the same refusal either way, so a probe
    /// learns nothing). The flow is left untouched: the genuine completion
    /// arrives later through the wallet's `redirect_uri`.
    CodeMismatch,
    /// The stable machine refusal code plus the bounded, client-safe reason.
    /// `browser_launched` marks a flow the browser started directly through
    /// the UI frontend: its refusal renders on the failure page. RP-initiated
    /// flows keep the protocol error instead, so the frontend returns the
    /// authorization error — and the original state — to the waiting relying
    /// party rather than leaving it on a 200 page.
    Failed {
        code: String,
        description: String,
        browser_launched: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowStoreError(pub String);

impl std::fmt::Display for FlowStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FlowStoreError {}

pub type StoreResult<T> = std::result::Result<T, FlowStoreError>;

#[async_trait]
pub trait FlowStore: Send + Sync {
    async fn insert(&self, flow: Flow, now: i64) -> StoreResult<()>;
    async fn get(&self, id: &str, now: i64) -> StoreResult<Option<Flow>>;
    /// Atomically claim the wallet-response slot. The claim holds a
    /// `lease_secs` processing lease: while the lease is live a retrying
    /// wallet is a replay, and once it expires the slot may be re-claimed so
    /// a crashed runner cannot strand the flow. Terminal results, replay
    /// protection and one-time collection are unaffected by lease expiry.
    async fn claim(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        lease_secs: i64,
    ) -> StoreResult<ClaimResult>;
    async fn finish(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        outcome: TerminalOutcome,
        response_code: Option<&str>,
    ) -> StoreResult<FinishResult>;
    /// Collect the flow's terminal result. `response_code` is the OpenID4VP
    /// §14.2 code the completing browser presents; a done flow with a minted
    /// code refuses without consuming when it is absent or wrong.
    async fn collect(
        &self,
        id: &str,
        now: i64,
        response_code: Option<&str>,
    ) -> StoreResult<CollectResult>;
    /// Atomically consume the flow's request_uri (V-15's "retrievable
    /// once", issue #163): the FIRST serve records `consumed` (the
    /// served artifact, the nonce when the POST path re-signed, and
    /// `now`); a retry within `grace_secs` returns the recorded bytes
    /// (idempotent); a later fetch, or a POST with a different nonce,
    /// is `Gone`.
    async fn consume_request(
        &self,
        id: &str,
        now: i64,
        grace_secs: i64,
        consumed: ConsumedRequest,
    ) -> StoreResult<ConsumeRequestResult>;
}

/// Single-process store used by tests and explicitly configured local deployments.
#[derive(Default)]
pub struct MemoryFlowStore {
    flows: Mutex<HashMap<String, Flow>>,
}

impl MemoryFlowStore {
    fn lock(&self) -> StoreResult<std::sync::MutexGuard<'_, HashMap<String, Flow>>> {
        self.flows
            .lock()
            .map_err(|_| FlowStoreError("flow store lock poisoned".into()))
    }

    fn remove_expired_retention(flows: &mut HashMap<String, Flow>, id: &str, now: i64) {
        if flows.get(id).is_some_and(|flow| !flow.retained(now)) {
            flows.remove(id);
        }
    }
}

#[async_trait]
impl FlowStore for MemoryFlowStore {
    async fn insert(&self, flow: Flow, now: i64) -> StoreResult<()> {
        let mut flows = self.lock()?;
        // Start-only abandonment must not accumulate sealed records forever.
        flows.retain(|_, existing| existing.retained(now));
        if flows.contains_key(&flow.id) {
            return Err(FlowStoreError("duplicate flow id".into()));
        }
        flows.insert(flow.id.clone(), flow);
        Ok(())
    }

    async fn get(&self, id: &str, now: i64) -> StoreResult<Option<Flow>> {
        let mut flows = self.lock()?;
        Self::remove_expired_retention(&mut flows, id, now);
        Ok(flows.get(id).cloned())
    }

    async fn claim(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        lease_secs: i64,
    ) -> StoreResult<ClaimResult> {
        let mut flows = self.lock()?;
        Self::remove_expired_retention(&mut flows, id, now);
        let Some(flow) = flows.get_mut(id) else {
            return Ok(ClaimResult::Unknown);
        };
        if flow.expired(now) {
            return Ok(ClaimResult::Expired);
        }
        match &flow.outcome {
            Outcome::Pending => {}
            // The holder's lease expired without a terminal result while the
            // request is still live, so the slot is free again: a retrying
            // wallet re-claims it and re-drives verification under a fresh
            // claim. Past request expiry no re-drive could succeed anyway, and
            // the original holder may still finish and deliver late.
            Outcome::Processing(_) if flow.lease_until <= now && now < flow.expires_at => {}
            _ => return Ok(ClaimResult::Replay),
        }
        flow.outcome = Outcome::Processing(claim_id.to_owned());
        flow.lease_until = now.saturating_add(lease_secs);
        Ok(ClaimResult::Claimed(Box::new(flow.clone())))
    }

    async fn finish(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        outcome: TerminalOutcome,
        response_code: Option<&str>,
    ) -> StoreResult<FinishResult> {
        let mut flows = self.lock()?;
        Self::remove_expired_retention(&mut flows, id, now);
        let Some(flow) = flows.get_mut(id) else {
            return Ok(FinishResult::Conflict);
        };
        if !matches!(&flow.outcome, Outcome::Processing(current) if current == claim_id) {
            return Ok(FinishResult::Conflict);
        }
        if let TerminalOutcome::Failed { description, .. } = &outcome {
            flow.failure_description = description.clone();
        }
        // Only a done result mints the Response Code: a refusal carries no
        // credential material, so its page needs no binding.
        if let TerminalOutcome::Done(_) = &outcome {
            flow.response_code = response_code.unwrap_or_default().to_owned();
        }
        flow.outcome = outcome.into();
        flow.clear_secrets();
        Ok(FinishResult::Finished)
    }

    async fn collect(
        &self,
        id: &str,
        now: i64,
        response_code: Option<&str>,
    ) -> StoreResult<CollectResult> {
        let mut flows = self.lock()?;
        Self::remove_expired_retention(&mut flows, id, now);
        let Some(flow) = flows.get_mut(id) else {
            return Ok(CollectResult::Unknown);
        };
        let result = match &flow.outcome {
            Outcome::Pending if flow.expired(now) => CollectResult::Expired,
            Outcome::Pending | Outcome::Processing(_) => return Ok(CollectResult::Pending),
            // The Response Code gate (issue #84): a done flow is collected
            // only by the requester the wallet handed the code to — the
            // browser that opened the wallet (same-device) or the DC API
            // answer the frontend itself relays. A missing or wrong code
            // refuses without consuming, so a probe cannot burn the
            // genuine completion that arrives later through the wallet's
            // redirect_uri. A flow persisted before the field existed has
            // an empty code and refuses the same way: fail closed — a
            // cookie alone never collects.
            Outcome::Done(result) => {
                let stored = &flow.response_code;
                let presented = response_code.unwrap_or("");
                if stored.is_empty() || stored != presented {
                    return Ok(CollectResult::CodeMismatch);
                }
                CollectResult::Done(result.clone())
            }
            Outcome::Failed(code) => CollectResult::Failed {
                code: code.clone(),
                description: flow.failure_description.clone(),
                browser_launched: crate::ui::is_ui_requester(flow.requester.as_deref()),
            },
            Outcome::Collected => return Ok(CollectResult::Unknown),
        };
        flow.outcome = Outcome::Collected;
        flow.clear_secrets();
        Ok(result)
    }

    async fn consume_request(
        &self,
        id: &str,
        now: i64,
        grace_secs: i64,
        consumed: ConsumedRequest,
    ) -> StoreResult<ConsumeRequestResult> {
        let mut flows = self.lock()?;
        Self::remove_expired_retention(&mut flows, id, now);
        let Some(flow) = flows.get_mut(id) else {
            return Ok(ConsumeRequestResult::Unknown);
        };
        if flow.expired(now) {
            return Ok(ConsumeRequestResult::Expired);
        }
        // The record is read, never taken: the Replay and Gone paths
        // must leave it in place (a take() here would let the fetch
        // AFTER a successful idempotent retry re-consume the flow —
        // exactly the re-fetch hole #163 closes).
        let record = flow.request_consumed.clone();
        match record {
            None => {
                // The FIRST serve: record the artifact the caller is
                // about to answer with. A concurrent second fetch finds
                // the record and takes the Replay path below.
                flow.request_consumed = Some(consumed);
                Ok(ConsumeRequestResult::First(Box::new(flow.clone())))
            }
            Some(record) => {
                let nonce = consumed.wallet_nonce.as_deref();
                match record
                    .replay(now, grace_secs)
                    .filter(|r| r.same_fetch(nonce))
                {
                    Some(replay) => Ok(ConsumeRequestResult::Replay(replay.clone())),
                    None => Ok(ConsumeRequestResult::Gone),
                }
            }
        }
    }
}
