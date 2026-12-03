//! The WMP surface's service glue: the config types and the client
//! pieces the service's HTTP wiring needs. The member machinery lives
//! in wallet-core's `wmp-member` crate (PR #176): this module
//! re-exports its surface and carries the request builders the
//! responder/relay cores construct.

pub use wmp_member::authzen::parse_authzen_decision;
pub use wmp_member::{
    AuthZenEntity, AuthZenRequest, Decision, JoinedGroup, ParsedInvite, SpocpPdp, WmpConfig,
    WmpCredential, WmpGroupDeclaration, WmpInvite, WmpRelayTarget, WmpSurface,
};

use crate::wmp_relay::VerifiedOutcome;

/// The presentation decision's AuthZEN request.
pub fn present_request(
    verifier_id: &str,
    audience: &str,
    nonce: &str,
    type_ids: &[String],
) -> AuthZenRequest {
    AuthZenRequest {
        subject: AuthZenEntity {
            kind: "verifier",
            id: verifier_id.to_owned(),
            properties: None,
        },
        resource: AuthZenEntity {
            kind: "wmp_audience",
            id: audience.to_owned(),
            properties: None,
        },
        action: "present",
        context: serde_json::json!({
            "credential_type_ids": type_ids,
            "nonce": nonce,
        }),
    }
}

/// The relay decision's AuthZEN request.
pub fn relay_request(verifier_id: &str, group: &str, outcome: &VerifiedOutcome) -> AuthZenRequest {
    AuthZenRequest {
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
