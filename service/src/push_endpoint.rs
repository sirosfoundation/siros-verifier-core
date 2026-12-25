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
//! 3. per credential, issuer trust FIRST — [`TrustGate::permits`] decides the
//!    evidence-bound `TrustQuery` (PDP, go-trust/AuthZEN) before any status
//!    fetch, so a credential a denied issuer chose can't drive an outbound
//!    status-URL fetch,
//! 4. for a trusted issuer, [`TrustGate::verify_status`] checks the Token Status
//!    List (fetch, trust the signer, read the revocation bit) — revoked or
//!    unresolvable fails the whole push,
//! 5. [`TrustGate::issue_receipt`] seals the decision LAST, only after trust and
//!    revocation pass — no accepting receipt is sealed before revocation,
//! 6. return `{ accepted, credentials: [{ query_id, vct, iss, accepted, receipt }] }`
//!    — each `receipt` is the sealed JWS the holder keeps for non-repudiation,
//!    and `accepted` is true only when every credential was accepted.
//!
//! A bounded per-client fixed-window rate limit sheds floods before any work.
//!
//! Issuer keys are resolved by `/.well-known/jwt-vc-issuer` JWKS discovery
//! (x5c fallback) — crypto under the resolved key, **trust** under the PDP.
//! Only SD-JWT presentations are supported; an mdoc in `vp_token` fails closed
//! at verify. The endpoint is **opt-in**: its state is published at startup
//! only when the deployment enables it (`SIROS_VERIFIER_PUSH_ENABLED` +
//! `SIROS_VERIFIER_PUSH_AUDIENCE`), via [`set_push_state`] (the
//! `set_ready_store` pattern), so the route is not served otherwise.
//! A replay guard refuses a nonce already accepted within its freshness window.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use actix_web::{web, HttpRequest, HttpResponse};
use serde_json::json;

use siros_verifier_core::push_verify;
use siros_verifier_core_tunnelbana::{fetch_issuer_jwks, TrustGate};

/// The content-type the holder submits a push under.
const PUSH_CONTENT_TYPE: &str = "application/oid4vp-push+json";
/// The most distinct issuer hints a single push may carry — a cap enforced
/// before any JWKS fetch, so an outsized push can't fan out network calls.
const MAX_ISSUER_HINTS: usize = 8;
/// A ceiling on the replay cache so a flood of distinct nonces can't grow it
/// unbounded; past it, expired entries are purged and, failing that, the
/// oldest window is dropped.
const MAX_REPLAY_ENTRIES: usize = 16_384;
/// How many push verifications may run on the blocking pool at once — bounds
/// the CPU-bound work so a burst can't starve the async workers or the pool.
const MAX_CONCURRENT_VERIFICATIONS: usize = 8;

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
    /// The issuer role the trust query asks go-trust about (`action.name`); it
    /// must match the issuer role the go-trust policy keys on.
    pub role: String,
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

static VERIFY_PERMITS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

/// The bounded permit pool for CPU-bound verifications on the blocking pool.
fn verify_permits() -> &'static Arc<tokio::sync::Semaphore> {
    VERIFY_PERMITS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A bounded, in-memory seen-nonce cache (the `set_ready_store`-style
/// singleton). A nonce is recorded only on an accepting receipt, and a repeat
/// within its freshness window is refused — so a captured push cannot be
/// replayed to mint fresh receipts while its KB-JWT is still fresh.
#[derive(Default)]
struct ReplayCache {
    /// `nonce` -> unix expiry (the freshness window's end).
    seen: Mutex<HashMap<String, i64>>,
}

static REPLAY: OnceLock<ReplayCache> = OnceLock::new();

fn replay() -> &'static ReplayCache {
    REPLAY.get_or_init(ReplayCache::default)
}

/// The result of an atomic [`ReplayCache::claim`].
enum Claim {
    /// The nonce was free; a processing marker is now held (release or commit).
    Fresh,
    /// The nonce is already claimed or accepted within its window — a replay.
    Replay,
    /// Every slot holds a live marker; refuse rather than evict one.
    Full,
}

impl ReplayCache {
    /// Atomically claim a nonce before any verification, under a single lock,
    /// so two concurrent submissions of the same nonce cannot both pass the
    /// check and both be accepted (the check and the insert are one critical
    /// section). On [`Claim::Fresh`] a marker is inserted that must be either
    /// committed (on acceptance) or released (on any non-acceptance). The cache
    /// fails closed on [`Claim::Full`] — a live marker is replay-protection
    /// state and is never evicted.
    fn claim(&self, nonce: &str, now: i64, lease: i64) -> Claim {
        let mut seen = self.seen.lock().expect("replay cache");
        seen.retain(|_, &mut expiry| expiry > now);
        if seen.contains_key(nonce) {
            return Claim::Replay;
        }
        if seen.len() >= MAX_REPLAY_ENTRIES {
            return Claim::Full;
        }
        seen.insert(nonce.to_owned(), now + lease);
        Claim::Fresh
    }

    /// Drop a claimed-but-not-accepted nonce so a failed submission does not
    /// strand it (or hold a slot) for the rest of the window.
    fn release(&self, nonce: &str) {
        self.seen.lock().expect("replay cache").remove(nonce);
    }
}

/// An RAII claim on a nonce: releases it on drop unless committed, so every
/// early-return path in the handler (a verify error, a refusal, `accepted:false`)
/// frees the nonce, while an accepted push keeps the marker for replay defense.
struct ReplayClaim {
    nonce: String,
    committed: bool,
}

impl ReplayClaim {
    fn new(nonce: String) -> Self {
        Self {
            nonce,
            committed: false,
        }
    }

    /// Keep the marker: the push was accepted, so the nonce stays recorded for
    /// the rest of its freshness window.
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ReplayClaim {
    fn drop(&mut self) {
        if !self.committed {
            replay().release(&self.nonce);
        }
    }
}

/// The fixed rate-limit window (seconds).
const RATE_LIMIT_WINDOW_SECS: i64 = 60;
/// Default pushes allowed per client per window; override with
/// `SIROS_VERIFIER_PUSH_RATE_PER_MIN` (0 disables the limit entirely).
const RATE_LIMIT_DEFAULT_PER_WINDOW: u32 = 60;
/// A ceiling on the rate table, bounded like the replay cache.
const MAX_RATE_ENTRIES: usize = 16_384;

/// A bounded, in-memory per-client fixed-window rate limiter. The verify path
/// is deliberately expensive (issuer-key discovery, signature checks, a PDP
/// round-trip per credential); without a limit one client could drive that
/// cost unbounded. Keyed by the forwarded client address, so it is per-client
/// only behind a proxy that sets a trustworthy `X-Forwarded-For`.
struct RateLimiter {
    /// Requests allowed per window; 0 disables.
    per_window: u32,
    window_secs: i64,
    /// client key -> (window start unix, count so far this window).
    table: Mutex<HashMap<String, (i64, u32)>>,
}

static RATE: OnceLock<RateLimiter> = OnceLock::new();

fn rate_limiter() -> &'static RateLimiter {
    RATE.get_or_init(|| {
        let per_window = std::env::var("SIROS_VERIFIER_PUSH_RATE_PER_MIN")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(RATE_LIMIT_DEFAULT_PER_WINDOW);
        RateLimiter {
            per_window,
            window_secs: RATE_LIMIT_WINDOW_SECS,
            table: Mutex::new(HashMap::new()),
        }
    })
}

impl RateLimiter {
    /// `true` if the request is within budget, `false` if the client is over it.
    /// A disabled limiter (`per_window == 0`) always allows.
    fn check(&self, key: &str, now: i64) -> bool {
        if self.per_window == 0 {
            return true;
        }
        let mut table = self.table.lock().expect("rate table");
        // Drop fully-rolled-over windows so the table stays bounded.
        table.retain(|_, &mut (start, _)| now - start < self.window_secs);
        if table.len() >= MAX_RATE_ENTRIES && !table.contains_key(key) {
            // The table is full of live windows — fail closed for a new client
            // rather than grow without bound.
            return false;
        }
        let entry = table.entry(key.to_owned()).or_insert((now, 0));
        if now - entry.0 >= self.window_secs {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_window {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// `POST /verification/push` — verify a pushed presentation and return the
/// sealed decision receipt synchronously.
pub async fn post_push(req: HttpRequest, body: web::Bytes) -> HttpResponse {
    let Some(state) = push_state() else {
        return HttpResponse::ServiceUnavailable()
            .json(json!({ "error": "the push endpoint is not configured" }));
    };

    let now = now_unix();

    // Per-client rate limit (fixed window), before any parsing or crypto so a
    // flood is shed cheaply. The client is the forwarded peer address — per
    // client only behind a proxy that sets a trustworthy X-Forwarded-For
    // (see the README); otherwise it degrades to a single global bucket.
    let client_key = req
        .connection_info()
        .realip_remote_addr()
        .unwrap_or("unknown")
        .to_owned();
    if !rate_limiter().check(&client_key, now) {
        return HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", RATE_LIMIT_WINDOW_SECS.to_string()))
            .json(json!({ "error": "rate limit exceeded; retry later" }));
    }

    // Enforce the push content-type (the `+json` structured suffix).
    let content_type = req
        .headers()
        .get(actix_web::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(PUSH_CONTENT_TYPE)
    {
        return HttpResponse::UnsupportedMediaType()
            .json(json!({ "error": format!("expected content-type {PUSH_CONTENT_TYPE}") }));
    }

    // 1. Parse (strict JSON).
    let assertion = match push_verify::parse(&body) {
        Ok(a) => a,
        Err(e) => return HttpResponse::BadRequest().json(json!({ "error": e.to_string() })),
    };

    // Replay guard: a nonce accepted within its still-valid window cannot be
    // resubmitted (it would otherwise mint a fresh receipt for captured bytes).
    // Atomically claim the nonce BEFORE any verification: the check and the
    // marker insert are one critical section, so two concurrent submissions of
    // the same nonce cannot both pass and both be accepted. The claim is held
    // as an RAII guard — released on every non-acceptance path, committed only
    // on an accepting receipt.
    // Retain the marker through the KB-JWT's full acceptance window — not just
    // `max_age_secs`. A KB accepted now can carry an `iat` up to the freshness
    // leeway in the future and still verifies until `iat + max_age + leeway`,
    // so the marker must outlive `max_age + 2*leeway` (+1 for the inclusive
    // boundary); otherwise the identical push could obtain a second receipt.
    let retention = siros_verifier_core::sdjwt::replay_retention_secs(state.max_age_secs.max(1));
    let claim = match replay().claim(&assertion.nonce, now, retention) {
        Claim::Fresh => ReplayClaim::new(assertion.nonce.clone()),
        Claim::Replay => {
            return HttpResponse::Conflict()
                .json(json!({ "error": "this nonce was already accepted (replay)" }));
        }
        Claim::Full => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", state.max_age_secs.max(1).to_string()))
                .json(json!({
                    "error": "replay-protection capacity exhausted; retry after the freshness window"
                }));
        }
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
    // Cap the distinct issuer hints before any fetch, so an outsized push
    // can't drive a fan-out of network calls.
    if hints.len() > MAX_ISSUER_HINTS {
        return HttpResponse::BadRequest()
            .json(json!({ "error": "too many distinct credential issuers in one push" }));
    }
    let resolver = fetch_issuer_jwks(hints).await;

    // 3. Crypto-verify on the blocking pool (CPU-bound; a bounded permit keeps
    // a burst of pushes from starving the async workers). Fail-closed: issuer
    // signature, disclosures, and the KB bound to (this verifier, holder nonce).
    let assertion_v = assertion.clone();
    let verifier_id = state.verifier_id.clone();
    let max_age = state.max_age_secs;
    let permit = verify_permits()
        .clone()
        .acquire_owned()
        .await
        .expect("verify semaphore is never closed");
    let verify_result = actix_web::rt::task::spawn_blocking(move || {
        let _permit = permit; // held until the verification finishes
        push_verify::verify_push(&assertion_v, &verifier_id, &resolver, now, max_age)
    })
    .await;
    let verified = match verify_result {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return HttpResponse::BadRequest().json(json!({ "error": e.to_string() })),
        Err(_) => {
            return HttpResponse::InternalServerError()
                .json(json!({ "error": "the verification task failed" }))
        }
    };

    // 4. Per credential: issuer trust FIRST, then revocation, then the sealed
    // receipt — in that order. Each issuer is judged by go-trust under its
    // evidence-bound TrustQuery (not a bare `iss`). ALL credentials must be
    // accepted for the push to be accepted; every sealed receipt is returned.
    let mut all_accepted = true;
    let mut credentials = Vec::with_capacity(verified.len());
    for c in &verified {
        let request = match push_verify::trust_request(c, &state.role, &assertion.nonce) {
            Ok(r) => r,
            Err(e) => return HttpResponse::BadRequest().json(json!({ "error": e.to_string() })),
        };
        // 4a. Evidence-bound issuer trust BEFORE any status fetch
        // (docs/CONFIGURATION.md: "the credential issuer must be permitted
        // before any status-list fetch occurs"). A self-issued credential
        // go-trust would deny thus never triggers an outbound fetch of its
        // attacker-chosen status URL, nor a signer evaluation.
        let trusted = match state.trust_gate.permits(&request, now).await {
            Ok(t) => t,
            Err(e) => {
                return HttpResponse::InternalServerError()
                    .json(json!({ "error": format!("the trust decision failed: {e}") }))
            }
        };
        // 4b. Revocation, only for a trusted issuer: resolve and check the
        // Token Status List reference (fetch, trust its signer, read the bit).
        // A revoked, unverifiable, or unresolvable status fails the WHOLE push,
        // fail-closed.
        if trusted {
            if let Err(code) = state.trust_gate.verify_status(c.status.as_ref(), now).await {
                let http = match code.as_str() {
                    "credential_revoked" | "status_list_signer_not_trusted" => 403,
                    "invalid_status_list" => 400,
                    _ => 503, // status_list_unavailable, trust_unavailable
                };
                return HttpResponse::build(
                    actix_web::http::StatusCode::from_u16(http)
                        .unwrap_or(actix_web::http::StatusCode::SERVICE_UNAVAILABLE),
                )
                .json(json!({ "accepted": false, "query_id": c.query_id, "error": code }));
            }
        }
        // 4c. Seal the receipt only now — after trust and (for a trusted
        // issuer) revocation have passed: no accepting receipt is sealed before
        // revocation succeeds. An untrusted issuer gets a sealed DENY receipt.
        let (accepted, receipt) = match state.trust_gate.issue_receipt(&request, now).await {
            Ok(r) => r,
            Err(e) => {
                return HttpResponse::InternalServerError()
                    .json(json!({ "error": format!("the trust decision failed: {e}") }))
            }
        };
        all_accepted &= accepted;
        credentials.push(json!({
            "query_id": c.query_id,
            "vct": c.vct,
            "iss": c.iss,
            "accepted": accepted,
            "receipt": receipt,
        }));
    }

    // Keep the nonce marker only on overall acceptance; otherwise the guard
    // drops here and releases it (the push wasn't accepted, so the nonce is not
    // spent). The marker was reserved atomically before verification, so the
    // accepted push is replay-protected without a second check-then-write race.
    if all_accepted {
        claim.commit();
    }
    HttpResponse::Ok().json(json!({
        "accepted": all_accepted,
        "credentials": credentials,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(per_window: u32) -> RateLimiter {
        RateLimiter {
            per_window,
            window_secs: 60,
            table: Mutex::new(HashMap::new()),
        }
    }

    #[test]
    fn replay_claim_is_atomic_releasable_and_fails_closed() {
        let cache = ReplayCache::default();
        let (now, lease) = (1_000_i64, 300_i64);
        // A fresh claim takes the slot; a second claim of the same nonce is a
        // replay (the check and insert are one critical section).
        assert!(matches!(cache.claim("n1", now, lease), Claim::Fresh));
        assert!(matches!(cache.claim("n1", now, lease), Claim::Replay));
        // Releasing a non-accepted claim frees the nonce.
        cache.release("n1");
        assert!(matches!(cache.claim("n1", now, lease), Claim::Fresh));
        cache.release("n1");
        // Full of live markers -> refuse (fail closed), never evicting one.
        for i in 0..MAX_REPLAY_ENTRIES {
            assert!(matches!(
                cache.claim(&format!("f{i}"), now, lease),
                Claim::Fresh
            ));
        }
        assert!(matches!(cache.claim("new", now, lease), Claim::Full));
        // Once the window passes, expired slots free up and claims admit again.
        assert!(matches!(
            cache.claim("new", now + lease + 1, lease),
            Claim::Fresh
        ));
    }

    #[test]
    fn replay_claim_guard_releases_on_drop_and_keeps_on_commit() {
        let (now, lease) = (5_000_i64, 300_i64);
        // An uncommitted guard releases the nonce when it drops.
        assert!(matches!(
            replay().claim("guard-drop", now, lease),
            Claim::Fresh
        ));
        drop(ReplayClaim::new("guard-drop".to_owned()));
        assert!(matches!(
            replay().claim("guard-drop", now, lease),
            Claim::Fresh
        ));
        replay().release("guard-drop");
        // A committed guard keeps the marker (the accepted push stays protected).
        assert!(matches!(
            replay().claim("guard-keep", now, lease),
            Claim::Fresh
        ));
        ReplayClaim::new("guard-keep".to_owned()).commit();
        assert!(matches!(
            replay().claim("guard-keep", now, lease),
            Claim::Replay
        ));
        replay().release("guard-keep");
    }

    #[test]
    fn rate_limit_allows_budget_then_refuses_then_rolls_over() {
        let rl = limiter(2);
        assert!(rl.check("a", 1_000)); // 1st
        assert!(rl.check("a", 1_001)); // 2nd
        assert!(!rl.check("a", 1_002)); // over budget in the same window
                                        // A different client has an independent budget.
        assert!(rl.check("b", 1_002));
        // Once the window fully rolls over, the client is allowed again.
        assert!(rl.check("a", 1_000 + 60));
    }

    #[test]
    fn rate_limit_zero_disables_the_limit() {
        let rl = limiter(0);
        for t in 0..1_000 {
            assert!(rl.check("a", t));
        }
    }
}
