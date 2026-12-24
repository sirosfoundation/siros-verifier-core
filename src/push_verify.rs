// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Push-presentation verification — the inbound half of the NO BU3 scenario 2b
//! M2M flow (Annex 3's assertion model).
//!
//! The holder pushes a wallet-initiated presentation with **no verifier request
//! object**: it self-generates the nonce and key-binds its credentials to
//! `(verifier audience, nonce)`. This module is the sans-I/O core that accepts
//! that push and verifies it:
//!
//! 1. parse the `oid4vp.push` assertion (`{ type, audience, nonce, dcql_query,
//!    vp_token }`),
//! 2. check the push is addressed to THIS verifier (`audience`),
//! 3. cryptographically verify each SD-JWT presentation — issuer signature,
//!    disclosures, and the KB-JWT bound to `(audience, nonce)` with a freshness
//!    window — via [`crate::sdjwt::verify`] under `HolderBinding::Required` (the
//!    `caller_nonce` / CS-15 §5.6 assertion model: the holder supplied the
//!    nonce, and its freshness is the replay defence),
//! 4. hand back the verified credentials, and the canonical request an
//!    acceptance decision (and its sealed receipt) binds to.
//!
//! Fail-closed: a wrong type, a wrong audience, an empty `vp_token`, or any one
//! presentation that does not verify refuses the WHOLE push — never a partial
//! acceptance. Issuer **trust** and the **sealed receipt** are deliberately NOT
//! here: trust is a policy decision (go-trust over AuthZEN) and the receipt is
//! signed with the verifier's key — both belong to the transport/service layer,
//! which calls [`trust_request`] and [`crate::receipt::issue`]. The key
//! resolver is injected so this core pins no trust of its own.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::sdjwt::{
    self, HolderBinding, IssuerEvidence, IssuerKeyResolver, StatusRef, VerifyParams,
};

/// The content-type the holder delivers the push under, and the `type` member.
pub const PUSH_CONTENT_TYPE: &str = "application/oid4vp-push+json";
pub const PUSH_TYPE: &str = "oid4vp.push";

/// The default freshness window for the holder-supplied nonce (the KB-JWT
/// `iat`): without a verifier request to carry a server nonce, the assertion
/// model leans on freshness, so the window is deliberately short.
pub const DEFAULT_MAX_AGE_SECS: i64 = 300;

/// The pushed assertion the holder delivers (`application/oid4vp-push+json`).
#[derive(Debug, Clone, Deserialize)]
pub struct PushAssertion {
    /// The message discriminator — MUST be `oid4vp.push`.
    #[serde(rename = "type", default)]
    pub kind: String,
    /// The audience the holder bound the presentation to — MUST be this
    /// verifier's identifier.
    pub audience: String,
    /// The holder-chosen challenge the KB-JWT is bound to.
    pub nonce: String,
    /// The DCQL query the holder answered (verbatim), for the record.
    #[serde(default)]
    pub dcql_query: Option<Value>,
    /// The presentations, DCQL object form: `{ "<query id>": ["<presentation>", …] }`.
    pub vp_token: Map<String, Value>,
}

/// One credential whose presentation verified (crypto + KB binding). Issuer
/// trust has NOT been evaluated — the caller passes `iss` to the trust layer.
#[derive(Debug, Clone)]
pub struct VerifiedCredential {
    /// The DCQL query id this presentation answered.
    pub query_id: String,
    /// The credential type (`vct`).
    pub vct: String,
    /// The issuer identifier (from the issuer-signed JWT) — for display.
    pub iss: String,
    /// The issuer's verified evidence (leaf chain and/or key). The trust
    /// decision binds the subject identity to THIS, never to the raw `iss`
    /// (the `TrustQuery` discipline), so the caller builds the trust query
    /// from it rather than from `iss`.
    pub issuer_evidence: IssuerEvidence,
    /// The verified, disclosed claims.
    pub claims: Map<String, Value>,
    /// base64url(SHA-256) over the exact compact presentation bytes. Carried
    /// into the decision request so the sealed receipt binds *this* submission,
    /// not merely its issuer and type.
    pub presentation_sha256: String,
    /// The credential's Token Status List reference (`status.status_list`), when
    /// it carries one. The caller MUST resolve and check it (fetch the list,
    /// verify its signer's trust, read the revocation bit) before accepting —
    /// the crypto core does no I/O, so revocation is the transport layer's to
    /// enforce, fail-closed.
    pub status: Option<StatusRef>,
}

/// Why a push was refused. Every variant is a hard refusal — there is no
/// partial-acceptance path.
#[derive(Debug)]
pub enum VerifyError {
    /// The `type` member was not `oid4vp.push`.
    BadType(String),
    /// The push was addressed to a different audience than this verifier.
    AudienceMismatch { expected: String, got: String },
    /// The `vp_token` carried no presentations.
    EmptyVpToken,
    /// The assertion or a `vp_token` entry was malformed.
    Malformed(String),
    /// A presentation did not verify (signature, disclosures, or the KB
    /// binding to audience/nonce/freshness). The query id is named; the rule
    /// text is the verifier's own and never travels back to the holder.
    Crypto { query_id: String, error: String },
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::BadType(got) => {
                write!(f, "unexpected push type {got:?} (want {PUSH_TYPE})")
            }
            VerifyError::AudienceMismatch { expected, got } => {
                write!(
                    f,
                    "the push audience {got:?} is not this verifier {expected:?}"
                )
            }
            VerifyError::EmptyVpToken => write!(f, "the push carried an empty vp_token"),
            VerifyError::Malformed(why) => write!(f, "the push is malformed: {why}"),
            VerifyError::Crypto { query_id, error } => {
                write!(
                    f,
                    "the presentation for query {query_id:?} did not verify: {error}"
                )
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// Parse an `oid4vp.push` assertion from the delivered body bytes. Strict
/// JSON (`json_strict`): a duplicate key is rejected rather than silently
/// taking the last value, so a push cannot smuggle a second `audience`/`nonce`.
pub fn parse(body: &[u8]) -> Result<PushAssertion, VerifyError> {
    let value =
        crate::json_strict::from_slice(body).map_err(|e| VerifyError::Malformed(e.to_string()))?;
    serde_json::from_value(value).map_err(|e| VerifyError::Malformed(e.to_string()))
}

/// Verify a pushed presentation under the assertion model. Returns the verified
/// credentials (issuer trust still to be evaluated by the caller). Fail-closed:
/// any failure refuses the whole push.
///
/// `expected_audience` is this verifier's own identifier (the KB-JWT `aud` and
/// the assertion's `audience` must both equal it). `now`/`max_age_secs` bound
/// the KB-JWT `iat` freshness. `resolver` resolves the issuer verification key
/// (trust is evaluated separately on the returned `iss`).
pub fn verify_push(
    assertion: &PushAssertion,
    expected_audience: &str,
    resolver: &dyn IssuerKeyResolver,
    now: i64,
    max_age_secs: i64,
) -> Result<Vec<VerifiedCredential>, VerifyError> {
    if assertion.kind != PUSH_TYPE {
        return Err(VerifyError::BadType(assertion.kind.clone()));
    }
    if assertion.audience != expected_audience {
        return Err(VerifyError::AudienceMismatch {
            expected: expected_audience.to_owned(),
            got: assertion.audience.clone(),
        });
    }
    if assertion.vp_token.is_empty() {
        return Err(VerifyError::EmptyVpToken);
    }

    let mut verified = Vec::new();
    for (query_id, value) in &assertion.vp_token {
        let presentations = value.as_array().ok_or_else(|| {
            VerifyError::Malformed(format!("vp_token[{query_id:?}] is not an array"))
        })?;
        if presentations.is_empty() {
            return Err(VerifyError::Malformed(format!(
                "vp_token[{query_id:?}] is empty"
            )));
        }
        for entry in presentations {
            let presentation = entry.as_str().ok_or_else(|| {
                VerifyError::Malformed(format!("vp_token[{query_id:?}] holds a non-string"))
            })?;
            // The assertion-model binding: the KB-JWT must bind to our
            // audience and the holder's nonce, fresh within the window. No
            // transaction data and no response_mode were served (there was no
            // request), so both are empty — the verifier refuses a KB that
            // carries transaction_data_hashes it never asked for.
            let params = VerifyParams::new(
                now,
                HolderBinding::Required {
                    aud: expected_audience,
                    nonce: &assertion.nonce,
                    max_age_secs,
                    transaction_data: &[],
                    expected_response_mode: "",
                },
            );
            let cv = sdjwt::verify(presentation, resolver, &params).map_err(|e| {
                VerifyError::Crypto {
                    query_id: query_id.clone(),
                    error: e.to_string(),
                }
            })?;
            let presentation_sha256 = {
                use sha2::Digest as _;
                crate::b64u(sha2::Sha256::digest(presentation.as_bytes()).as_slice())
            };
            let issuer_evidence = cv.issuer;
            verified.push(VerifiedCredential {
                query_id: query_id.clone(),
                vct: cv.vct,
                iss: issuer_evidence.iss.clone(),
                issuer_evidence,
                claims: cv.claims,
                presentation_sha256,
                status: cv.status,
            });
        }
    }
    Ok(verified)
}

/// The AuthZEN trust request for one verified credential — the shape go-trust
/// expects (the [`crate::trust::TrustQuery`]): `subject`/`resource` of
/// `type: key` bound to the issuer's evidence (never the raw `iss`), and
/// `action.name` = `role` with `action.parameters.credential_types` (go-trust
/// #270/#309). The presentation's `sha256` and the holder `nonce` are added to
/// `context`, so the sealed receipt the gate issues over this request binds the
/// exact submitted bytes — not merely the issuer and type. Fail-closed: an
/// issuer whose identity cannot be bound to its evidence is refused here,
/// before go-trust is consulted.
pub fn trust_request(
    credential: &VerifiedCredential,
    role: &str,
    nonce: &str,
) -> Result<Value, VerifyError> {
    let query =
        crate::trust::TrustQuery::for_issuer(&credential.issuer_evidence, role, &credential.vct)
            .map_err(|e| VerifyError::Crypto {
                query_id: credential.query_id.clone(),
                error: format!("the issuer is not bound to its evidence: {e}"),
            })?;
    let mut request = query.to_authzen();
    let context = request
        .as_object_mut()
        .expect("to_authzen returns an object")
        .entry("context")
        .or_insert_with(|| json!({}));
    context["presentation_sha256"] = json!(credential.presentation_sha256);
    context["nonce"] = json!(nonce);
    Ok(request)
}

// The crypto tests build real SD-JWT presentations with the `testutil`
// helpers (a feature, as the crate's other tests use it). `make test` runs
// `cargo test --all-features`; otherwise `cargo test --features testutil`.
#[cfg(all(test, feature = "testutil"))]
mod tests {
    use super::*;
    use crate::sdjwt::{HashAlg, StaticKey};
    use crate::testutil::{ec_jwk, issue, present, public_of, IssueSpec, KbSpec};

    const VERIFIER: &str = "x509_san_dns:verifier.example.test";
    const NONCE: &str = "nonce-abc-123";
    const NOW: i64 = 1_800_000_000;

    /// Build a pushed assertion carrying one EBWOID-like SD-JWT, key-bound to
    /// (aud, nonce). Returns (assertion_json_bytes, issuer_public_jwk).
    fn make_push(
        aud: &str,
        nonce: &str,
        kb_aud: &str,
        kb_nonce: &str,
        iat: i64,
    ) -> (Vec<u8>, jose_rs::jwk::Jwk) {
        let issuer = ec_jwk("ES256", "issuer-1");
        let holder = ec_jwk("ES256", "holder-1");
        let mut spec = IssueSpec::new(json!({
            "vct": "eu.ebw.oid.1",
            "iss": "https://issuer.example.test",
            "legal_name": "Transport Dubois SARL",
        }));
        spec.holder_pub = Some(public_of(&holder));
        let issued = issue(&issuer, &spec).expect("issue");
        let presentation = present(
            &issued,
            &[],
            Some(KbSpec {
                holder: &holder,
                aud: kb_aud,
                nonce: kb_nonce,
                iat,
            }),
            HashAlg::Sha256,
        )
        .expect("present");
        let assertion = json!({
            "type": PUSH_TYPE,
            "audience": aud,
            "nonce": nonce,
            "dcql_query": { "credentials": [] },
            "vp_token": { "ebwoid": [presentation] },
        });
        (serde_json::to_vec(&assertion).unwrap(), public_of(&issuer))
    }

    fn resolver(issuer_pub: jose_rs::jwk::Jwk) -> StaticKey {
        StaticKey(issuer_pub)
    }

    #[test]
    fn a_well_formed_push_verifies() {
        let (body, issuer_pub) = make_push(VERIFIER, NONCE, VERIFIER, NONCE, NOW);
        let assertion = parse(&body).expect("parse");
        let verified = verify_push(
            &assertion,
            VERIFIER,
            &resolver(issuer_pub),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .expect("verifies");
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].query_id, "ebwoid");
        assert_eq!(verified[0].vct, "eu.ebw.oid.1");
        assert_eq!(verified[0].iss, "https://issuer.example.test");
    }

    #[test]
    fn a_wrong_audience_is_refused() {
        // The holder bound to VERIFIER, but we verify as someone else.
        let (body, issuer_pub) = make_push(VERIFIER, NONCE, VERIFIER, NONCE, NOW);
        let assertion = parse(&body).expect("parse");
        let err = verify_push(
            &assertion,
            "x509_san_dns:other.example.test",
            &resolver(issuer_pub),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::AudienceMismatch { .. }), "{err}");
    }

    #[test]
    fn a_kb_bound_to_the_wrong_nonce_is_refused() {
        // The assertion claims NONCE, but the KB-JWT was signed over a
        // different nonce — the crypto check must catch it.
        let (body, issuer_pub) = make_push(VERIFIER, NONCE, VERIFIER, "some-other-nonce", NOW);
        let assertion = parse(&body).expect("parse");
        let err = verify_push(
            &assertion,
            VERIFIER,
            &resolver(issuer_pub),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::Crypto { .. }), "{err}");
    }

    #[test]
    fn a_stale_kb_is_refused() {
        // iat far in the past, outside the freshness window.
        let (body, issuer_pub) = make_push(VERIFIER, NONCE, VERIFIER, NONCE, NOW - 10_000);
        let assertion = parse(&body).expect("parse");
        let err = verify_push(
            &assertion,
            VERIFIER,
            &resolver(issuer_pub),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::Crypto { .. }), "{err}");
    }

    #[test]
    fn the_wrong_type_is_refused() {
        let assertion = PushAssertion {
            kind: "something.else".to_owned(),
            audience: VERIFIER.to_owned(),
            nonce: NONCE.to_owned(),
            dcql_query: None,
            vp_token: Map::new(),
        };
        let err = verify_push(
            &assertion,
            VERIFIER,
            &StaticKey(ec_jwk("ES256", "k")),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::BadType(_)), "{err}");
    }

    #[test]
    fn an_empty_vp_token_is_refused() {
        let assertion = PushAssertion {
            kind: PUSH_TYPE.to_owned(),
            audience: VERIFIER.to_owned(),
            nonce: NONCE.to_owned(),
            dcql_query: None,
            vp_token: Map::new(),
        };
        let err = verify_push(
            &assertion,
            VERIFIER,
            &StaticKey(ec_jwk("ES256", "k")),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::EmptyVpToken), "{err}");
    }

    #[test]
    fn an_empty_presentation_array_is_refused() {
        let mut vp_token = Map::new();
        vp_token.insert("ebwoid".to_owned(), Value::Array(vec![]));
        let assertion = PushAssertion {
            kind: PUSH_TYPE.to_owned(),
            audience: VERIFIER.to_owned(),
            nonce: NONCE.to_owned(),
            dcql_query: None,
            vp_token,
        };
        let err = verify_push(
            &assertion,
            VERIFIER,
            &StaticKey(ec_jwk("ES256", "k")),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::Malformed(_)), "{err}");
    }

    #[test]
    fn trust_request_is_the_authzen_shape_bound_to_evidence_and_bytes() {
        // Use a real verified credential so the issuer evidence is genuine.
        let (body, issuer_pub) = make_push(VERIFIER, NONCE, VERIFIER, NONCE, NOW);
        let assertion = parse(&body).expect("parse");
        let verified = verify_push(
            &assertion,
            VERIFIER,
            &resolver(issuer_pub),
            NOW,
            DEFAULT_MAX_AGE_SECS,
        )
        .expect("verifies");
        let req = trust_request(&verified[0], "sd-jwt-vc-issuer", NONCE).expect("trust request");
        // AuthZEN shape (go-trust TrustQuery): subject/resource type=key, and
        // action.name = role with credential_types in parameters.
        assert_eq!(req["subject"]["type"], "key");
        assert_eq!(req["action"]["name"], "sd-jwt-vc-issuer");
        assert_eq!(
            req["action"]["parameters"]["credential_types"][0],
            "eu.ebw.oid.1"
        );
        // Bound to the exact bytes + nonce via context.
        assert_eq!(
            req["context"]["presentation_sha256"],
            verified[0].presentation_sha256
        );
        assert_eq!(req["context"]["nonce"], NONCE);
        // The subject id is derived from evidence, not the raw iss string.
        assert!(req["subject"]["id"].is_string());
    }
}
