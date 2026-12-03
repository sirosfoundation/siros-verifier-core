//! The responder — the `verifier.present` flow's core (WMP-SURFACE §3).
//!
//! A group member initiates; the verifier (as the holder of its own
//! credentials) responds. This module is the transport-independent core
//! of increment 4: the request shape (the params' parse and validation),
//! the PDP evaluation (go-spocp, fail-closed), and the §5.6 assertion
//! generation. The session transport (MLS decrypt → wmp-core session
//! dispatch → the flow notifications) lands with the relay leg.

use crate::wmp::{AuthZenEntity, AuthZenRequest, SpocpPdp};
use anyhow::{anyhow, Context, Result};
use jose_rs::jwk::Jwk;
use serde::Deserialize;
use std::path::Path;
use wmp_core::types::IdentityAssertion;

use crate::wmp::Decision;

/// The `verifier.present` flow's `wmp.flow.start` params (WMP-SURFACE
/// §3.1): every REQUIRED field enforced here — an absent or wrong-typed
/// field refuses the flow before any policy or credential work.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentParams {
    /// The DCQL query: `credentials: [{id, format, meta}]` naming what
    /// the initiator wants. `request_uri`/`presentation_definition` are
    /// not used — the verifier's credential catalogue is addressed
    /// directly.
    pub dcql_query: DcqlQuery,
    /// The initiator's challenge — binds the presentation.
    pub nonce: String,
    /// The initiator's WMP identifier — the presentation's audience.
    pub audience: String,
    /// The initiator's metadata, verbatim when its acceptance policy
    /// wants more.
    #[serde(default)]
    pub client_metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcqlQuery {
    /// The credential queries, by `id`.
    pub credentials: Vec<DcqlCredential>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcqlCredential {
    pub id: String,
    pub format: String,
    pub meta: DcqlMeta,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcqlMeta {
    /// The `vct` values an SD-JWT-VC query matches (vc+sd-jwt).
    #[serde(default)]
    pub vct_values: Vec<String>,
    /// The doctype an mdoc query matches (mso_mdoc).
    #[serde(default)]
    pub doctype_value: String,
}

impl DcqlCredential {
    /// Does this query's meta match a credential's type identifier?
    pub fn matches(&self, format: &str, type_id: &str) -> bool {
        if self.format != format {
            return false;
        }
        match self.format.as_str() {
            "vc+sd-jwt" => self.meta.vct_values.iter().any(|v| v == type_id),
            "mso_mdoc" => self.meta.doctype_value == type_id,
            _ => false,
        }
    }
}

/// A held credential, loaded at boot: the raw token, its holder key,
/// and the presentation's inputs.
pub struct HeldCredential {
    pub format: String,
    pub type_id: String,
    /// The holder's private key (the credential's `cnf` key).
    pub key: Jwk,
    /// The raw credential artifact (the SD-JWT with its disclosures,
    /// or the mdoc bytes encoded base64url).
    pub token: String,
}

/// The responder's error: what a denial is on the wire.
#[derive(Debug)]
pub enum ResponderError {
    /// The PDP denied the presentation (or failed — fail-closed): the
    /// flow completes as `wmp.flow.error` with `data.cause:
    /// policy_denied`; the rule text never travels.
    PolicyDenied,
    /// A query id no held credential satisfies: fail-closed, the
    /// query id named.
    NoMatch(String),
    /// Malformed params.
    BadRequest(String),
}

/// The presentation result (wmp-openid4x §3.2.4): the DCQL object
/// form — `{"<credential query id>": ["<presentation>", ...]}`.
#[derive(Debug, Clone)]
pub struct PresentResult {
    pub vp_token: serde_json::Map<String, serde_json::Value>,
}

/// The responder core: the PDP decision + the presentation generation.
pub struct Responder {
    verifier_id: String,
    pdp: SpocpPdp,
    credentials: Vec<HeldCredential>,
    clock: fn() -> i64,
}

const ERR_POLICY_DENIED: &str = "policy_denied";

impl Responder {
    pub fn new(
        verifier_id: String,
        pdp: SpocpPdp,
        credentials: Vec<HeldCredential>,
        clock: fn() -> i64,
    ) -> Self {
        Self {
            verifier_id,
            pdp,
            credentials,
            clock,
        }
    }

    /// The whole responder flow, less the notifications: parse, the
    /// PDP evaluation, the presentation generation.
    pub async fn present(
        &self,
        params_raw: &serde_json::Value,
    ) -> Result<PresentResult, ResponderError> {
        let params: PresentParams = serde_json::from_value(params_raw.clone())
            .map_err(|e| ResponderError::BadRequest(format!("the verifier.present params: {e}")))?;
        // The PDP evaluation: may this verifier present to this audience?
        // (Fail-closed — an unreachable or malformed PDP denies.)
        let request = AuthZenRequest::present(
            &self.verifier_id,
            &params.audience,
            &params.nonce,
            &self.credentials_type_ids(),
        );
        match self.pdp.evaluate(&request).await {
            Decision::Allow => {}
            Decision::Deny => return Err(ResponderError::PolicyDenied),
        }
        // The presentation generation: each query id must match at
        // least one held credential (fail-closed — an unmatched query
        // id refuses the WHOLE presentation, never an empty result).
        let mut vp = serde_json::Map::new();
        for query in &params.dcql_query.credentials {
            let mut tokens: Vec<serde_json::Value> = Vec::new();
            for credential in &self.credentials {
                if !query.matches(&credential.format, &credential.type_id) {
                    continue;
                }
                let token = self.presentation(credential, &params)?;
                tokens.push(serde_json::Value::String(token));
            }
            if tokens.is_empty() {
                return Err(ResponderError::NoMatch(query.id.clone()));
            }
            vp.insert(query.id.clone(), serde_json::Value::Array(tokens));
        }
        Ok(PresentResult { vp_token: vp })
    }

    /// The held credentials (the test surface; the assertion test
    /// reaches one credential by index).
    pub fn credentials_for_test(&self) -> &[HeldCredential] {
        &self.credentials
    }

    fn credentials_type_ids(&self) -> Vec<String> {
        self.credentials.iter().map(|c| c.type_id.clone()).collect()
    }

    /// One held credential's presentation: the raw token, bound to the
    /// requester when the format carries its own binding (an SD-JWT
    /// KB: the holder key signs (audience, nonce, sd_hash)).
    fn presentation(
        &self,
        credential: &HeldCredential,
        params: &PresentParams,
    ) -> std::result::Result<String, ResponderError> {
        match credential.format.as_str() {
            "vc+sd-jwt" => {
                key_bind_sd_jwt(credential, &params.audience, &params.nonce, (self.clock)())
                    .map_err(ResponderError::internal)
            }
            // mso_mdoc: the raw device-bound token rides verbatim (the
            // mdoc's own device binding is the presentation's binding).
            "mso_mdoc" => Ok(credential.token.clone()),
            other => Err(ResponderError::internal(anyhow!(
                "unsupported held-credential format: {other}"
            ))),
        }
    }

    /// The §5.6 identity assertion: the presentation the verifier
    /// attaches to its own outbound messages (sender-initiated). Built
    /// from the same machinery the flow's presentations use.
    pub fn identity_assertion(
        &self,
        credential: &HeldCredential,
        audience: &str,
        nonce: &str,
    ) -> Result<IdentityAssertion> {
        let token = key_bind_sd_jwt(credential, audience, nonce, (self.clock)())
            .unwrap_or_else(|_| credential.token.clone());
        Ok(IdentityAssertion {
            r#type: "verifiable_presentation".to_owned(),
            format: credential.format.clone(),
            vp_token: token,
            audience: audience.to_owned(),
            nonce: nonce.to_owned(),
            disclosed_claims: Vec::new(),
            x5c: Vec::new(),
            trust_hints: Vec::new(),
        })
    }
}

/// The SD-JWT holder binding: the KB-JWT over (audience, nonce,
/// sd_hash) signed with the credential's holder key, appended to the
/// raw token.
fn key_bind_sd_jwt(
    credential: &HeldCredential,
    audience: &str,
    nonce: &str,
    now: i64,
) -> Result<String> {
    use base64::Engine;
    use jose_rs::jws::compact::{sign_with_jwk_options, SignOptions};
    use sha2::Digest;
    // The sd_hash digests the SD-JWT WITH its disclosures — everything
    // except the KB itself.
    let sd_hash = {
        let digest = sha2::Sha256::digest(credential.token.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    };
    let claims = serde_json::json!({
        "aud": audience,
        "nonce": nonce,
        "iat": now,
        "sd_hash": sd_hash,
    });
    // The header's alg follows the holder key's own alg (an Ed25519
    // holder key signs EdDSA, a P-256 key ES256) — never hardcoded.
    let alg = credential
        .key
        .alg
        .clone()
        .ok_or_else(|| anyhow!("the held credential's key carries no alg"))?;
    let mut header = jose_rs::JoseHeader::new(&alg);
    header.typ = Some("kb+jwt".to_owned());
    let kb = sign_with_jwk_options(
        &credential.key,
        &serde_json::to_vec(&claims)?,
        &header,
        &SignOptions::new(),
    )?;
    Ok(format!("{}~{kb}", credential.token))
}

impl ResponderError {
    fn internal(e: anyhow::Error) -> ResponderError {
        ResponderError::BadRequest(format!("the presentation generation failed: {e:#}"))
    }

    /// The wire cause the `wmp.flow.error` carries.
    pub fn cause(&self) -> &'static str {
        match self {
            ResponderError::PolicyDenied => ERR_POLICY_DENIED,
            ResponderError::NoMatch(_) | ResponderError::BadRequest(_) => "bad_request",
        }
    }
}

impl AuthZenRequest {
    /// The presentation request: may **the verifier** present its held
    /// credentials to this audience, for this nonce?
    pub fn present(verifier_id: &str, audience: &str, nonce: &str, type_ids: &[String]) -> Self {
        Self {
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
}

/// Load the held credentials at boot (fail-fast): the paths resolve
/// against the config directory; both the key and the credential
/// artifact are read.
pub fn load_credentials(
    config: &[crate::wmp::WmpCredential],
    config_dir: &Path,
) -> Result<Vec<HeldCredential>> {
    config
        .iter()
        .map(|c| {
            let resolve = |path: &str| {
                let path = Path::new(path);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    config_dir.join(path)
                }
            };
            let key_pem = std::fs::read_to_string(resolve(&c.key_path))
                .with_context(|| format!("the wmp credential key {}", c.key_path))?;
            let key = jose_rs::jwk::jwk_from_pem(&key_pem)
                .with_context(|| format!("the wmp credential key {}", c.key_path))?;
            // PKCS#8 carries no JOSE alg label — derive it from the key's
            // own curve (the KB header's alg must follow the key).
            let key = match key.alg {
                Some(_) => key,
                None => {
                    let alg = match key.crv.as_deref() {
                        Some("P-256") => "ES256",
                        Some("P-384") => "ES384",
                        Some("Ed25519") => "EdDSA",
                        other => {
                            return Err(anyhow!(
                                "the wmp credential key {}: no alg and no known curve {other:?}",
                                c.key_path
                            ))
                        }
                    };
                    let mut key = key;
                    key.alg = Some(alg.to_owned());
                    key
                }
            };
            let token = std::fs::read_to_string(resolve(&c.credential_path))
                .with_context(|| format!("the wmp credential {}", c.credential_path))?;
            Ok(HeldCredential {
                format: c.format.clone(),
                type_id: c.type_id.clone(),
                key,
                token: token.trim().to_owned(),
            })
        })
        .collect()
}
