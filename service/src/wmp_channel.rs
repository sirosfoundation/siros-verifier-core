//! The WMP message channel (WMP-SURFACE step 6): the inbound message
//! endpoint, the decrypt/dispatch/encrypt cycle, and the session's
//! outgoing queue.
//!
//! `POST /wmp/messages?group=<id>` receives an MLS-encrypted WMP
//! message; the surface decrypts it, hands the plaintext JSON-RPC to
//! the peer's `handle_request_sync`, and the response (or none, for a
//! notification) encrypts back to the same group.

use crate::wmp::WmpSurface;
use actix_web::{web, HttpResponse};
use base64::Engine;
use serde::Deserialize;

/// `POST /wmp/messages?group=<id>` — one encrypted WMP message.
///
/// The body is `{"ciphertext": "<base64url>"}`: the MLS ciphertext the
/// sender produced with the group's current epoch. The surface
/// decrypts with the member's own provider, dispatches the plaintext
/// JSON-RPC in-process, and the response encrypts back to the same
/// group.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundMessage {
    pub ciphertext: String,
}

pub async fn post_message(
    state: web::Data<crate::wmp_http::WmpEndpointState>,
    query: web::Query<std::collections::BTreeMap<String, String>>,
    body: web::Json<InboundMessage>,
) -> HttpResponse {
    let group = match query.get("group") {
        Some(g) => g.clone(),
        None => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "the group query parameter is required"
            }))
        }
    };
    let surface = &state.surface;
    // Only a JOINED group accepts messages — an unjoined group's
    // ciphertext cannot decrypt (no key material); the refusal is
    // fail-closed before any decode.
    if !surface.is_joined(&group).await {
        return HttpResponse::NotFound().json(serde_json::json!({
            "error": "unknown group"
        }));
    }
    let result = surface.decrypt_and_dispatch(&group, &body.ciphertext).await;
    match result {
        Ok(response) => match response {
            Some((plaintext, _epoch)) => {
                // The response encrypts back into the group.
                match surface.encrypt_response(&group, &plaintext) {
                    Ok(ciphertext) => HttpResponse::Ok().json(serde_json::json!({
                        "ciphertext": ciphertext,
                    })),
                    Err(e) => {
                        tracing::error!("the WMP response encrypt failed: {e:#}");
                        HttpResponse::InternalServerError().json(serde_json::json!({
                            "error": "encrypt_failed"
                        }))
                    }
                }
            }
            None => HttpResponse::Accepted().finish(),
        },
        Err(code) => HttpResponse::BadRequest().json(serde_json::json!({
            "error": code,
        })),
    }
}
