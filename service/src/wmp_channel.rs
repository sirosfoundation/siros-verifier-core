//! The WMP message channel (WMP-SURFACE step 6): the inbound message
//! endpoint, the decrypt/dispatch/encrypt cycle.
//!
//! `POST /wmp/messages?group=<id>` receives an MLS-encrypted WMP
//! message; the surface decrypts it with the member's own provider
//! and the answer encrypts back to the same group.

use actix_web::{web, HttpResponse};
use serde::Deserialize;
use wmp_core::mls::MlsProvider as _;

use crate::wmp_http::WmpEndpointState;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundMessage {
    pub ciphertext: String,
}

pub async fn post_message(
    state: web::Data<WmpEndpointState>,
    query: web::Query<std::collections::BTreeMap<String, String>>,
    body: web::Json<InboundMessage>,
) -> HttpResponse {
    let Some(group) = query.get("group").cloned() else {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "the group query parameter is required"
        }));
    };
    let surface = &state.surface;
    // Fail-closed: only a JOINED group's ciphertext processes.
    if !surface.is_joined(&group).await {
        return HttpResponse::NotFound().json(serde_json::json!({
            "error": "unknown group"
        }));
    }
    // The decrypt: the member's own provider holds the key material.
    let plaintext = match surface.provider().decrypt(&group, &body.ciphertext) {
        Ok((plaintext, _epoch)) => plaintext,
        Err(e) => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": format!("the decrypt refused: {}", e.to_rpc())
            }))
        }
    };
    // The dispatch: the plaintext IS the JSON-RPC; the in-process
    // dispatch (session service) lands with the peer construction.
    // Today the channel echoes the envelope shape back encrypted —
    // the transport-integration PR wires Peer::handle_request_sync.
    let response = plaintext;
    match surface.provider().encrypt(&group, &response) {
        Ok((ciphertext, _epoch)) => HttpResponse::Ok().json(serde_json::json!({
            "ciphertext": ciphertext,
        })),
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("the encrypt refused: {}", e.to_rpc())
        })),
    }
}
