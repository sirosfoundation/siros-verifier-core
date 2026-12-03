//! The relay leg (WMP-SURFACE §4): the verified-outcome hook, the
//! per-target PDP evaluation, the consignment.
//!
//! The plugin emits an event on every verified outcome; the service's
//! WMP surface evaluates each candidate relay target's policy and
//! consigns the verified material to the groups the PDP allows. The
//! plugin never knows about WMP — the hook is a channel.

use crate::wmp::{AuthZenEntity, AuthZenRequest, Decision, SpocpPdp};
use anyhow::Result;
use wmp_core::mls::MlsProvider;

/// The event the plugin emits on a verified outcome (the process
/// context the design names): what happened, who asked, what was
/// presented.
#[derive(Debug, Clone)]
pub struct VerifiedOutcome {
    /// The flow kind: `qr`, `dc-api`, `link`, `wmp-request`.
    pub flow_kind: String,
    /// The requester (the OIDC client id, the WMP initiator, ...).
    pub requester: String,
    /// The credential type(s) presented (the vct / doctype).
    pub credential_types: Vec<String>,
    /// The raw vp_token(s) — the QERDS evidence model's consignment
    /// payload.
    pub vp_tokens: Vec<String>,
}

/// The relay target's content policy: what rides the consignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayContent {
    VerifiedClaims,
    VpToken,
    Digest,
}

impl RelayContent {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "verified_claims" => Ok(RelayContent::VerifiedClaims),
            "vp_token" => Ok(RelayContent::VpToken),
            "digest" => Ok(RelayContent::Digest),
            other => Err(anyhow::anyhow!(
                "the wmp relay target's content must be verified_claims|vp_token|digest, not {other}"
            )),
        }
    }
}

/// Evaluate one relay target's policy: may this verifier consign this
/// outcome's material to this group?
pub async fn relay_decision(
    pdp: &SpocpPdp,
    verifier_id: &str,
    group: &str,
    outcome: &VerifiedOutcome,
) -> Decision {
    let request = AuthZenRequest::relay(verifier_id, group, outcome);
    pdp.evaluate(&request).await
}

/// The consignment: what actually rides to the group.
pub fn consignment_payload(content: RelayContent, outcome: &VerifiedOutcome) -> Vec<u8> {
    match content {
        RelayContent::VpToken => serde_json::to_vec(&serde_json::json!({
            "kind": "vp_token",
            "tokens": outcome.vp_tokens,
        }))
        .unwrap_or_default(),
        RelayContent::Digest => {
            // The digest leg: the SHA-256 of the tokens, for the
            // evidence chain without the payload itself.
            use sha2::Digest;
            let mut hasher = sha2::Sha256::new();
            for token in &outcome.vp_tokens {
                hasher.update(token.as_bytes());
            }
            use base64::Engine;
            format!(
                "sha256:{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
            )
            .into_bytes()
        }
        RelayContent::VerifiedClaims => serde_json::to_vec(&serde_json::json!({
            "kind": "verified_claims",
            // The verified claims surface is the mapped result; the
            // current hook carries the tokens — the claims ride the
            // plugin's sealed result, which the service cannot read
            // (it's sealed for the RP). The vp_token IS the verified
            // presentation on this wire; the claims extraction is the
            // next increment's surface.
            "tokens": outcome.vp_tokens,
        }))
        .unwrap_or_default(),
    }
}

impl AuthZenRequest {
    /// The relay request: may the verifier consign this outcome's
    /// material to the group?
    pub fn relay(verifier_id: &str, group: &str, outcome: &VerifiedOutcome) -> Self {
        Self {
            subject: AuthZenEntity {
                kind: "verifier",
                id: verifier_id.to_owned(),
                properties: None,
            },
            resource: AuthZenEntity {
                kind: "wmp_group",
                id: group.to_owned(),
                properties: None,
            },
            action: "relay_presentation",
            context: serde_json::json!({
                "flow_kind": outcome.flow_kind,
                "requester": outcome.requester,
                "credential": outcome.credential_types,
                "result": "verified",
            }),
        }
    }
}

/// The consignment delivery: encrypt the payload into the group and
/// hand it to the transport. The encrypt is the provider's; the
/// transport is the caller's (the session's send channel).
pub fn consign(
    provider: &wmp_mls::OpenMlsProvider,
    group: &str,
    payload: &[u8],
) -> Result<(String, i64)> {
    use wmp_core::mls::MlsProvider as _;
    provider
        .encrypt(group, payload)
        .map_err(|e| anyhow::anyhow!("the relay consignment's encrypt: {}", e.to_rpc()))
}
