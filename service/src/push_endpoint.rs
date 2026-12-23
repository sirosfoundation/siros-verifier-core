// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The push-presentation endpoint — the synchronous receive side of the NO BU3
//! scenario 2b M2M flow (Annex 3's assertion model).
//!
//! `POST /verification/push` accepts a wallet-initiated presentation the holder
//! submits over TLS — no verifier request object — and returns the **sealed
//! decision receipt as the response to the call**, exactly as Annex 3 describes
//! ("the Submitter receives «OK» and a sealed receipt as response to the
//! API-call"). The flow:
//!
//! 1. parse the `oid4vp.push` assertion,
//! 2. [`push_verify::verify_push`] — crypto-verify each SD-JWT presentation and
//!    its KB binding to `(this verifier, holder nonce)` (fail-closed),
//! 3. [`push_verify::decision_request`] → [`TrustGate::issue_receipt`] — the PDP
//!    (go-trust/AuthZEN) decides issuer trust and the gate seals the answer,
//! 4. return `{ accepted, receipt, credentials }` — the receipt is the sealed
//!    JWS the holder keeps for non-repudiation.
//!
//! The issuer key is resolved from the presentation's `x5c` ([`X5cLeaf`]):
//! crypto under the leaf key, **trust** under the PDP — never the header's own
//! chain. The endpoint's state is published once at startup via
//! [`set_push_state`] (the `set_ready_store` pattern), so the route is served
//! only when the `[wmp]`/verifier deployment wired it.

use std::sync::{Arc, OnceLock};

use actix_web::{web, HttpResponse};
use serde_json::json;

use siros_verifier_core::push_verify;
use siros_verifier_core_tunnelbana::{fetch_issuer_jwks, TrustGate};

/// The push endpoint's dependencies, published once at startup.
pub struct PushState {
    /// The trust gate that evaluates the PDP and seals the decision receipt —
    /// the same signer/PDP/policy the request-initiated flow uses.
    pub trust_gate: Arc<TrustGate>,
    /// This verifier's own identifier — the `audience` the holder must have
    /// bound the presentation to, and the KB-JWT `aud`.
    pub verifier_id: String,
    /// The KB-JWT freshness window (seconds) for the holder-supplied nonce.
    pub max_age_secs: i64,
}

static PUSH_STATE: OnceLock<Arc<PushState>> = OnceLock::new();

/// Publish the push endpoint's state (call once, at startup). A second call is
/// ignored — the first wins, as with the readiness store.
pub fn set_push_state(state: Arc<PushState>) {
    let _ = PUSH_STATE.set(state);
}

/// The published push state, when the deployment wired one.
pub fn push_state() -> Option<Arc<PushState>> {
    PUSH_STATE.get().cloned()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `POST /verification/push` — verify a pushed presentation and return the
/// sealed decision receipt synchronously.
pub async fn post_push(body: web::Bytes) -> HttpResponse {
    let Some(state) = push_state() else {
        return HttpResponse::ServiceUnavailable()
            .json(json!({ "error": "the push endpoint is not configured" }));
    };

    // 1. Parse.
    let assertion = match push_verify::parse(&body) {
        Ok(a) => a,
        Err(e) => return HttpResponse::BadRequest().json(json!({ "error": e.to_string() })),
    };

    // 2. Resolve the issuer keys: discover each presentation's issuer
    // (/.well-known/jwt-vc-issuer) and fetch its JWKS — the same resolver the
    // request-initiated flow uses. IssuerJwksPreloaded falls back to the x5c
    // leaf, so this covers both HAIP (x5c) and jwks issuers. A presentation
    // whose key never resolves fails closed at verify.
    let mut hints = std::collections::HashSet::new();
    for value in assertion.vp_token.values() {
        if let Some(arr) = value.as_array() {
            for entry in arr {
                if let Some(p) = entry.as_str() {
                    if let Ok(Some(hint)) = siros_verifier_core::sdjwt::issuer_key_hint(p) {
                        hints.insert(hint);
                    }
                }
            }
        }
    }
    let resolver = fetch_issuer_jwks(hints).await;

    // 3. Crypto-verify (fail-closed): issuer signature, disclosures, and the KB
    // bound to (this verifier, holder nonce). Trust is the PDP's call next.
    let now = now_unix();
    let verified = match push_verify::verify_push(
        &assertion,
        &state.verifier_id,
        &resolver,
        now,
        state.max_age_secs,
    ) {
        Ok(v) => v,
        Err(e) => return HttpResponse::BadRequest().json(json!({ "error": e.to_string() })),
    };

    // 4. Trust decision + sealed receipt over the canonical request.
    let request = push_verify::decision_request(&verified, &assertion.audience, &assertion.nonce);
    match state.trust_gate.issue_receipt(&request, now).await {
        Ok((accepted, receipt)) => {
            let credentials: Vec<_> = verified
                .iter()
                .map(|c| json!({ "query_id": c.query_id, "vct": c.vct, "iss": c.iss }))
                .collect();
            // The sealed receipt is returned either way (non-repudiation);
            // `accepted` carries the decision.
            HttpResponse::Ok().json(json!({
                "accepted": accepted,
                "receipt": receipt,
                "credentials": credentials,
            }))
        }
        Err(e) => HttpResponse::InternalServerError()
            .json(json!({ "error": format!("the trust decision failed: {e}") })),
    }
}
