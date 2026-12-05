//! The readiness and metrics endpoints: the single-tenant operational
//! surface (the deployment gaps' #1 item, issue #102).

use actix_web::{web, HttpResponse};
use std::sync::Arc;

use siros_verifier_core_tunnelbana::FlowStore;

/// The readiness state: the flow store handle (the downstream the probe
/// exercises) plus the boot's identity (the version, for the metrics
/// payload's context).
pub struct ReadyState {
    pub store: Arc<dyn FlowStore>,
}

/// The process-global readiness state: set once at boot (the store the
/// probes exercise), read by the endpoint on every call. The boot is
/// single-shot; the app_data cloning would need the store threaded
/// through the Proxy builder — the global is the honest shape for
/// boot-set state.
static READY: std::sync::OnceLock<Arc<dyn FlowStore>> = std::sync::OnceLock::new();

/// Record the store the readiness probe exercises (called once at boot).
pub fn set_ready_store(store: Arc<dyn FlowStore>) {
    let _ = READY.set(store);
}

/// `GET /ready` — the READINESS probe: one flow-store round-trip (a
/// `get` on a probe key — a memory or MongoDB read depending on the
/// backend). `/health` (liveness) answers as soon as the server binds;
/// readiness answers 503 when the store is unreachable, so a load
/// balancer stops routing before the first wallet POST 503s.
pub async fn ready() -> HttpResponse {
    // The readiness probe: one flow-store round-trip (the liveness probe
    // `/health` answers as soon as the server binds; readiness answers
    // 503 when the store is unreachable, so a load balancer stops
    // routing before the first wallet POST 503s).
    let Some(store) = READY.get() else {
        return HttpResponse::ServiceUnavailable()
            .json(serde_json::json!({ "ready": false, "reason": "the store was never set" }));
    };
    // A get on an id that never exists: the round-trip IS the probe
    // (the store answers `None` for a well-formed unknown id).
    match store.get("ready-probe", 0).await {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({ "ready": true })),
        Err(e) => {
            tracing::error!("the readiness probe's store round-trip failed: {e}");
            HttpResponse::ServiceUnavailable().json(serde_json::json!({ "ready": false }))
        }
    }
}

/// `GET /metrics` — the Prometheus text surface: the presentation
/// counters (rate, refusal mix, saturation). The step-split latency
/// stays in the timing drill (a log line per presentation); the
/// counters answer the alerting questions.
pub async fn metrics() -> HttpResponse {
    let m = siros_verifier_core_tunnelbana::metrics();
    use std::sync::atomic::Ordering;
    let body = format!(
        "# HELP vp_presentations_delivered_total Presentations that delivered a verified result.\n\
# TYPE vp_presentations_delivered_total counter\n\
vp_presentations_delivered_total {}\n\
# HELP vp_presentations_refused_total Refused presentations (every refusal code).\n\
# TYPE vp_presentations_refused_total counter\n\
vp_presentations_refused_total {}\n\
# HELP vp_presentations_in_flight Presentations in the pipeline (claimed, not finalized).\n\
# TYPE vp_presentations_in_flight gauge\n\
vp_presentations_in_flight {}\n",
        m.delivered.load(Ordering::Relaxed),
        m.refused.load(Ordering::Relaxed),
        m.in_flight.load(Ordering::Relaxed),
    );
    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4; charset=utf-8")
        .body(body)
}
