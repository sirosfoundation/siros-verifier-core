//! Fixtures shared by the tunnelbana integration test binaries.
//!
//! Each integration binary compiles this module independently, so a binary
//! that uses only part of it would warn the rest dead — allow that here.

#![allow(dead_code)]

use std::sync::OnceLock;

/// The fixtures' ONE receipt key pair: the same JWK feeds both the
/// signer and the ReceiptKey — mismatched halves would fail every
/// receipt verification, and a per-binary copy would trip Sonar's
/// duplication gate.
pub fn receipt_test_jwk() -> &'static jose_rs::jwk::Jwk {
    static JWK: OnceLock<jose_rs::jwk::Jwk> = OnceLock::new();
    JWK.get_or_init(|| jose_rs::jwk::generate_ec("P-256").unwrap())
}

/// The ReceiptKey for the test JWK's public half.
pub fn receipt_test_key() -> siros_verifier_core::receipt::ReceiptKey {
    siros_verifier_core::receipt::ReceiptKey::from_jwk(
        &serde_json::to_value(receipt_test_jwk().to_public_jwk()).unwrap(),
    )
    .unwrap()
}

/// The standard test gate: the mock PDP, the shared receipt pair, the
/// fixed identity. Every TrustGate::new construction in the test
/// binaries is this shape — one helper, no cross-file duplication.
pub fn test_gate(
    pdp: std::sync::Arc<dyn siros_verifier_core_tunnelbana::PdpClient>,
) -> siros_verifier_core_tunnelbana::TrustGate {
    siros_verifier_core_tunnelbana::TrustGate::new(
        pdp,
        std::sync::Arc::new(
            siros_verifier_core::oid4vp::software_signer(receipt_test_jwk()).unwrap(),
        ),
        receipt_test_key(),
        "k1",
        "core",
        "tenant",
        "pdp",
        3600,
    )
}

use siros_verifier_core_tunnelbana::flow::{ConsumeRequestResult, ConsumedRequest};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use siros_verifier_core_tunnelbana::{
    ClaimResult, CollectResult, FinishResult, Flow, FlowStore, MemoryFlowStore, StoreResult,
    TerminalOutcome,
};

/// A flow store whose claim round-trip advances the shared clock as if the
/// store call had consumed `advance` seconds.
pub struct ClockBumpingClaimStore {
    pub inner: MemoryFlowStore,
    pub clock: Arc<AtomicI64>,
    pub advance: i64,
}

#[async_trait]
impl FlowStore for ClockBumpingClaimStore {
    async fn insert(&self, flow: Flow, now: i64) -> StoreResult<()> {
        self.inner.insert(flow, now).await
    }

    async fn get(&self, id: &str, now: i64) -> StoreResult<Option<Flow>> {
        self.inner.get(id, now).await
    }

    async fn claim(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        lease_secs: i64,
    ) -> StoreResult<ClaimResult> {
        self.clock.fetch_add(self.advance, Ordering::SeqCst);
        self.inner.claim(id, now, claim_id, lease_secs).await
    }

    async fn finish(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        outcome: TerminalOutcome,
        response_code: Option<&str>,
    ) -> StoreResult<FinishResult> {
        self.inner
            .finish(id, now, claim_id, outcome, response_code)
            .await
    }

    async fn collect(
        &self,
        id: &str,
        now: i64,
        response_code: Option<&str>,
    ) -> StoreResult<CollectResult> {
        self.inner.collect(id, now, response_code).await
    }

    async fn consume_request(
        &self,
        id: &str,
        now: i64,
        grace_secs: i64,
        consumed: ConsumedRequest,
    ) -> StoreResult<ConsumeRequestResult> {
        // The store's injection point applies here too: every store call
        // advances the clock (a claim's lease semantics are
        // clock-sensitive, and the consume's grace window is too).
        self.clock.fetch_add(self.advance, Ordering::SeqCst);
        self.inner
            .consume_request(id, now, grace_secs, consumed)
            .await
    }
}

/// The §14.2 answer channel (issue #84): the done answer's `redirect_uri`
/// carries the one-time response code the completing browser presents.
/// Shared by the integration binaries so the channel's shape is pinned once.
pub fn bound_code(answer_body: &str) -> String {
    let answer: serde_json::Value =
        serde_json::from_str(answer_body).expect("the wallet answer is JSON");
    let redirect = answer["redirect_uri"]
        .as_str()
        .expect("the done answer carries redirect_uri");
    let code = redirect
        .rsplit("response_code=")
        .next()
        .expect("redirect_uri carries response_code");
    assert!(!code.is_empty(), "an empty response_code: {redirect}");
    code.to_owned()
}
