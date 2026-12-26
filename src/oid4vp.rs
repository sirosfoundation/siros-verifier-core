//! OpenID4VP verifier side: signed request object and encrypted response.
//!
//! Covers the `x509_hash` client identifier scheme, encrypted
//! `direct_post.jwt` and `dc_api.jwt` responses, DCQL for `dc+sd-jwt` and
//! `mso_mdoc`, and their distinct mdoc handover encodings. `credential_sets`
//! remains unsupported.
//!
//! Sans-IO: `create_request` returns the JWT to serve and a [`Session`] to keep
//! (sealed, in the real design); `process_response` takes the posted JWE.

use crate::error::{integrity, malformed, policy};
use crate::sdjwt::{self, CryptoVerified, HolderBinding, IssuerKeyResolver, VerifyParams};
use crate::trust::TrustQuery;
use crate::{b64u, b64u_decode, Error, Result};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use jose_rs::jwk::agreement::{agreement_key, peer_key};
use jose_rs::jwk::Jwk;
use jose_rs::jws;
use jose_rs::jws::compact::{sign_with_options, SignOptions};
use jose_rs::JoseHeader;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const REQUEST_AUD: &str = "https://self-issued.me/v2";
// Genuine Pixel Longfellow presentations exceed 1 MiB after CBOR and JWE
// base64 expansion. Keep independent token and plaintext ceilings.
const MAX_RESPONSE_JWE: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_PLAINTEXT: usize = 1024 * 1024;

pub struct RequestConfig {
    pub response_uri: String,
    pub dcql_query: Value,
    pub ttl_secs: i64,
    /// The curve of the per-transaction ephemeral response-encryption
    /// key (ECDH-ES): `None` keeps P-256 (the spec-mandated default —
    /// the German guidelines' V-14 names P-256 explicitly); `"P-384"`
    /// arms the request with a P-384 ephemeral for deployments moving
    /// to the P-384 minimum. The wallet encrypts the response to
    /// whatever curve the request advertises.
    pub response_encryption_curve: Option<String>,
    /// `client_metadata.vp_formats_supported` to advertise. `None` derives the
    /// existing SD-JWT/mdoc metadata from the requested credentials.
    pub vp_formats_supported: Option<Value>,
    /// Explicit client ID for formats that require a different scheme from the
    /// default x509_hash. `zkp_req` uses x509_san_dns or semantic_id.
    pub client_id: Option<String>,
    /// The transaction-data entries to serve in the request (TS12): the
    /// base64url-encoded JSON objects the wallet validates, displays, and
    /// binds into its KB. Empty for deployments that arm no transaction
    /// (the default).
    pub transaction_data: Vec<String>,
    /// The caller-supplied nonce (the CS-15 §5.6 assertion model: the
    /// consignment session's challenge reaches the wallet's KB proof
    /// through the request's nonce). `None` generates a fresh random
    /// nonce — the historic behavior. Found driving the acceptance
    /// round: the fresh mint bound the KB to a verifier-random value
    /// and the recipient's gate could not relate the presentation to
    /// the consignment session (delivery_failed RE04, 2026-11-25).
    pub caller_nonce: Option<String>,
    /// The caller-supplied client_id (the CS-15 §13 acceptance model's
    /// aud binding): the consignment session's id becomes the
    /// authorization request's client_id — the JAR's claim and the
    /// outer parameter — so the wallet's key binding JWT carries
    /// `aud` = the session id, the value the recipient's acceptance
    /// gate reads. The request object stays signed by the verifier's
    /// certificate (the x5c chain verifies unchanged); a bare client_id
    /// carries no scheme binding and the wallet's trust evaluation
    /// still runs on the verified chain. `None` keeps the
    /// format-driven or certificate-derived client_id — the historic
    /// behavior. Found driving the acceptance round: the KB's aud read
    /// the verifier's x509_hash form and the recipient's gate refused
    /// to relate the presentation to the consignment session (the
    /// delivery gate, 2026-11-26).
    pub caller_client_id: Option<String>,
    /// The ETSI TS 119 472-2 §6.3.2.2 EAAP profile's registrar dataset (the
    /// `verifier_info` registrar_dataset element, RO-02..12): the RP
    /// Registrar-provided data as the B.2 JSON members. `None` sends no
    /// `verifier_info` at all — the request stays the pre-EAAP shape and the
    /// OIDF conformance surfaces are unaffected.
    pub verifier_info: Option<Value>,
    /// The serialized WRPRC (`rc-wrp+jwt` per ETSI TS 119 475 §5.2), parsed
    /// and signature-checked at arm — a malformed one fails the arm — and
    /// carried as the `registration_cert` element (RO-13..16). The WRPRC's
    /// subject is always the FINAL relying party (GEN-5.2.4 NOTE 2), never
    /// the presenting intermediary; the intermediary's own credential is the
    /// WRPAC (ETSI TS 119 411-8), later increments.
    pub wrprc: Option<String>,
}

/// Everything the verifier must remember between request and response.
/// In the service this is AEAD-sealed; it holds the ephemeral private key.
fn default_response_mode() -> String {
    "direct_post.jwt".into()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub client_id: String,
    pub nonce: String,
    pub state: String,
    pub response_uri: String,
    pub dcql_query: Value,
    pub expires_at: i64,
    pub enc_key: Jwk,
    #[serde(default = "default_response_mode")]
    pub response_mode: String,
    /// Bare browser origin for the DC API holder-binding audience. Redirect
    /// flows leave this unset and use `client_id` instead.
    #[serde(default)]
    pub dc_api_origin: Option<String>,
    /// The transaction-data entries served in the request (TS12): the
    /// original base64url strings, kept so the presentation's KB can be
    /// checked against exactly these — a wallet that binds different
    /// entries (or none) is refused at verification.
    #[serde(default)]
    pub transaction_data: Vec<String>,
}

impl Session {
    fn holder_binding_audience(&self) -> String {
        self.dc_api_origin
            .as_ref()
            .map(|origin| format!("origin:{origin}"))
            .unwrap_or_else(|| self.client_id.clone())
    }

    /// The exact tag-24 SessionTranscriptBytes used by OpenID4VP mdoc. QR
    /// uses client_id/response_uri; DC API uses the bare platform origin.
    pub fn mdoc_session_transcript_bytes(&self) -> Result<Vec<u8>> {
        let thumbprint =
            jose_rs::jwk::thumbprint::thumbprint_sha256(&self.enc_key.to_public_jwk())?;
        let thumbprint = b64u_decode(&thumbprint)?;
        if thumbprint.len() != 32 {
            return Err(malformed("encryption JWK thumbprint must be 32 bytes"));
        }
        mdoc_transcript_parts(
            &self.response_mode,
            &self.client_id,
            &self.nonce,
            &self.response_uri,
            self.dc_api_origin.as_deref(),
            thumbprint,
        )
    }
}

fn mdoc_transcript_parts(
    mode: &str,
    client_id: &str,
    nonce: &str,
    response_uri: &str,
    origin: Option<&str>,
    thumbprint: Vec<u8>,
) -> Result<Vec<u8>> {
    use ciborium::Value as Cbor;
    let (handover, info) = match mode {
        // The direct_post family shares ONE handover (client_id, nonce,
        // thumbprint, response_uri): the `.jwt` suffix governs only the
        // response's encryption, not the transcript.
        "direct_post" | "direct_post.jwt" => (
            "OpenID4VPHandover",
            vec![
                Cbor::Text(client_id.to_owned()),
                Cbor::Text(nonce.to_owned()),
                Cbor::Bytes(thumbprint),
                Cbor::Text(response_uri.to_owned()),
            ],
        ),
        "dc_api.jwt" => (
            "OpenID4VPDCAPIHandover",
            vec![
                Cbor::Text(
                    origin
                        .filter(|origin| !origin.is_empty())
                        .ok_or_else(|| malformed("DC API origin is missing"))?
                        .to_owned(),
                ),
                Cbor::Text(nonce.to_owned()),
                Cbor::Bytes(thumbprint),
            ],
        ),
        _ => return Err(policy("unsupported mdoc response mode")),
    };
    let info = cbor_encode(&Cbor::Array(info));
    let transcript = Cbor::Array(vec![
        Cbor::Null,
        Cbor::Null,
        Cbor::Array(vec![
            Cbor::Text(handover.to_owned()),
            Cbor::Bytes(Sha256::digest(info).to_vec()),
        ]),
    ]);
    Ok(cbor_encode(&Cbor::Tag(
        24,
        Box::new(Cbor::Bytes(cbor_encode(&transcript))),
    )))
}

fn cbor_encode(value: &ciborium::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("in-memory CBOR write");
    out
}

#[derive(Debug)]
pub enum VerifiedCredential {
    SdJwt(Box<CryptoVerified>),
    Mdoc(Box<crate::mdoc::MdocVerified>),
}

impl VerifiedCredential {
    pub fn vct(&self) -> &str {
        match self {
            Self::SdJwt(verified) => &verified.vct,
            Self::Mdoc(verified) => &verified.doc_type,
        }
    }

    pub fn issuer_id(&self) -> Result<String> {
        match self {
            // The BOUND identity (issue #81): the SD-JWT path derives it
            // from the validated leaf — never raw `iss` — so the relying
            // party is told who actually signed, and two issuers cannot
            // collide on a forged name. The kid/JWKS profile's `iss`
            // stands (its own discovery binds it).
            Self::SdJwt(verified) => {
                let ev = &verified.issuer;
                if ev.x5c_der.is_empty() {
                    return Ok(ev.iss.clone());
                }
                let leaf = ev.x5c_der.first().expect("checked non-empty");
                crate::trust::issuer_leaf_identity(leaf)
            }
            Self::Mdoc(verified) => Ok(verified
                .issuer
                .x5c_der
                .first()
                .map(|leaf| x509_hash_client_id(leaf))
                .unwrap_or_default()),
        }
    }

    pub fn trust_query(
        &self,
        role: &str,
        mdoc_role: &str,
        credential_issuer_action: Option<&str>,
    ) -> Result<TrustQuery> {
        match self {
            // The query's subject is the BOUND identity (issue #81): the
            // leaf-derived one, never raw `iss` — so go-trust's name-vs-
            // leaf policy applies to the true signer (go-trust #270).
            // go-trust#309's role-derived mode: one action name for every
            // credential-issuer query, with the credential type doing the
            // routing in the PDP via action.parameters.credential_types.
            // `None` keeps the legacy per-type names (role for sd-jwt,
            // mdoc_role for mdoc) — the default until deployments restate
            // their policies in the action+credential_types shape.
            Self::SdJwt(verified) => {
                let action = credential_issuer_action.unwrap_or(role);
                TrustQuery::for_issuer(&verified.issuer, action, &verified.vct)
            }
            Self::Mdoc(verified) => {
                let action = credential_issuer_action.unwrap_or(mdoc_role);
                Ok(TrustQuery::for_mdoc_issuer(
                    &verified.issuer,
                    action,
                    &verified.doc_type,
                ))
            }
        }
    }

    pub fn claims(&self) -> Result<serde_json::Map<String, Value>> {
        match self {
            Self::SdJwt(verified) => Ok(verified.claims.clone()),
            Self::Mdoc(verified) => verified
                .elements
                .iter()
                .map(|(namespace, elements)| {
                    let mut object = serde_json::Map::new();
                    for (name, value) in elements {
                        object.insert(name.clone(), cbor_to_json(value)?);
                    }
                    Ok((namespace.clone(), Value::Object(object)))
                })
                .collect::<Result<serde_json::Map<_, _>>>()
                .map(|claims| {
                    let mut root = serde_json::Map::new();
                    root.extend(claims);
                    root
                }),
        }
    }

    /// The verified TS12 §3.6 transaction-binding evidence (V4): the KB's
    /// jti (the PSD2 Authentication Code), response_mode, and the amr
    /// categories the wallet applied — present exactly when the
    /// presentation bound transaction data. This is the PSD2 traceability
    /// record the relying party must receive with the claims.
    pub fn transaction_binding(&self) -> Option<&crate::sdjwt::TransactionBinding> {
        match self {
            Self::SdJwt(verified) => verified.transaction_binding.as_ref(),
            Self::Mdoc(_) => None,
        }
    }
}

fn cbor_to_json(value: &ciborium::Value) -> Result<Value> {
    use ciborium::Value as Cbor;
    Ok(match value {
        Cbor::Null => Value::Null,
        Cbor::Bool(value) => Value::Bool(*value),
        Cbor::Integer(value) => {
            let value = i128::from(*value);
            let value = serde_json::Number::from_i128(value)
                .ok_or_else(|| policy("mdoc integer claim is outside JSON range"))?;
            Value::Number(value)
        }
        Cbor::Float(value) => {
            let value = serde_json::Number::from_f64(*value)
                .ok_or_else(|| policy("mdoc float claim is outside JSON range"))?;
            Value::Number(value)
        }
        Cbor::Bytes(_) => {
            return Err(policy(
                "mdoc byte-string claims cannot be mapped to OIDC attributes",
            ))
        }
        Cbor::Text(value) => Value::String(value.clone()),
        Cbor::Array(values) => {
            Value::Array(values.iter().map(cbor_to_json).collect::<Result<_>>()?)
        }
        Cbor::Map(values) => {
            let mut object = serde_json::Map::new();
            for (name, value) in values {
                let Cbor::Text(name) = name else {
                    return Err(policy("mdoc claim map key is not text"));
                };
                if object.insert(name.clone(), cbor_to_json(value)?).is_some() {
                    return Err(policy("duplicate mdoc claim name"));
                }
            }
            Value::Object(object)
        }
        Cbor::Tag(_, value) => cbor_to_json(value)?,
        _ => return Err(policy("unsupported mdoc claim type")),
    })
}

#[derive(Debug)]
pub struct PresentationResult {
    pub credential_id: String,
    pub verified: VerifiedCredential,
}

pub fn x509_hash_client_id(leaf_der: &[u8]) -> String {
    format!("x509_hash:{}", b64u(&Sha256::digest(leaf_der)))
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS randomness");
    b64u(&b)
}

/// The leaf certificate of a request object's `x5c`, DER-encoded.
///
/// A verifier-signed request object always carries its chain (the reissue
/// path overwrites `x5c` unconditionally, so a stored JAR missing one
/// would be corrupt). Rotation matching uses the leaf to identify which
/// signing-key generation a flow belongs to.
pub fn request_object_chain_leaf(jar: &str) -> Result<Option<Vec<u8>>> {
    let header =
        jws::decode_header(jar).map_err(|e| malformed(format!("request object header: {e}")))?;
    let Some(x5c) = header.x5c else {
        return Ok(None);
    };
    let Some(leaf) = x5c.first() else {
        return Ok(None);
    };
    B64.decode(leaf)
        .map(Some)
        .map_err(|e| malformed(format!("request object x5c leaf: {e}")))
}

/// Reissue a stored request object with the wallet's POSTed `wallet_nonce`.
/// The signing key, encryption key, flow nonce, state, and response parameters
/// remain those of the original flow; only `wallet_nonce` is added.
pub fn reissue_request_with_wallet_nonce(
    jar: &str,
    wallet_nonce: &str,
    signer: &dyn kryptering::Signer,
    chain_der: &[Vec<u8>],
) -> Result<String> {
    if wallet_nonce.is_empty()
        || wallet_nonce.len() > 256
        || !wallet_nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(policy("invalid wallet_nonce"));
    }
    let mut header =
        jws::decode_header(jar).map_err(|e| malformed(format!("request object header: {e}")))?;
    if !matches!(header.alg.as_str(), "ES256" | "ES384")
        || header.typ.as_deref() != Some("oauth-authz-req+jwt")
    {
        return Err(policy("unsupported request object type"));
    }
    // #141: the stored JAR must verify against the selected generation
    // BEFORE the verifier re-signs it — otherwise a flow-store writer
    // could alter client_id, the DCQL query, the nonce, or the
    // response_uri in a pending JAR, and the verifier's WRPAC key would
    // sign the attacker-selected object (a verifier signing oracle).
    // The leaf is the same certificate the original signature was
    // produced under (the reissue is a rotation, not a new flow).
    let leaf = chain_der
        .first()
        .ok_or_else(|| policy("the reissue chain is empty"))?;
    let leaf_jwk = crate::sdjwt::jwk_from_cert_der(leaf)
        .map_err(|e| policy(format!("the reissue leaf does not parse: {e}")))?;
    jose_rs::jws::compact::verify_with_jwk(&leaf_jwk, jar)
        .map_err(|_| policy("the stored request object does not verify under this chain"))?;
    let payload = jar
        .split('.')
        .nth(1)
        .ok_or_else(|| malformed("request object has no payload"))?;
    let mut payload: Value = crate::json_strict::from_slice(&b64u_decode(payload)?)?;
    let object = payload
        .as_object_mut()
        .ok_or_else(|| malformed("request object payload is not an object"))?;
    object.insert("wallet_nonce".into(), json!(wallet_nonce));
    header.x5c = Some(chain_der.iter().map(|der| B64.encode(der)).collect());
    let opts = SignOptions::new().with_key_reference_headers(true);
    sign_with_options(
        signer,
        &serde_json::to_vec(&payload).unwrap(),
        &header,
        &opts,
    )
    .map_err(|e| Error::Crypto(format!("request signing failed: {e}")))
}

/// Build a signed request object. `signer` is any kryptering `Signer`, so the
/// long-term key can live in software, an HSM or a KMS behind the same trait.
pub fn create_request(
    cfg: &RequestConfig,
    signer: &dyn kryptering::Signer,
    alg: &str,
    chain_der: &[Vec<u8>],
    now: i64,
) -> Result<(String, Session)> {
    create_request_with_response_mode(cfg, signer, alg, chain_der, now, "direct_post.jwt", None)
}

/// Create a request for the W3C Digital Credentials API's encrypted-response
/// profile. Verification and response processing are identical to QR/direct
/// post; the signed request carries `expected_origins` instead of `response_uri`.
pub fn create_dc_api_request(
    cfg: &RequestConfig,
    signer: &dyn kryptering::Signer,
    alg: &str,
    chain_der: &[Vec<u8>],
    now: i64,
    origin: &str,
) -> Result<(String, Session)> {
    create_request_with_response_mode(cfg, signer, alg, chain_der, now, "dc_api.jwt", Some(origin))
}

/// Create a request for OID4VP's plain `direct_post` response mode: the
/// wallet returns the `vp_token` + `state` form in the clear (over TLS to
/// the `response_uri`) — no JWE layer. The tradeoff is the verifier's to
/// state: the presentation rides TLS without the response-encryption
/// layer. The mdoc session transcript is the SAME `OpenID4VPHandover` as
/// `direct_post.jwt` (client_id, nonce, thumbprint, response_uri) — the
/// `.jwt` suffix governs only the response's encryption, not the
/// transcript. The drill-proven plain arm (siros-flow-core's wallet drill
/// + the realeyes plain twin).
pub fn create_plain_request(
    cfg: &RequestConfig,
    signer: &dyn kryptering::Signer,
    alg: &str,
    chain_der: &[Vec<u8>],
    now: i64,
) -> Result<(String, Session)> {
    create_request_with_response_mode(cfg, signer, alg, chain_der, now, "direct_post", None)
}

fn create_request_with_response_mode(
    cfg: &RequestConfig,
    signer: &dyn kryptering::Signer,
    alg: &str,
    chain_der: &[Vec<u8>],
    now: i64,
    response_mode: &str,
    dc_api_origin: Option<&str>,
) -> Result<(String, Session)> {
    if let Some(origin) = dc_api_origin {
        let authority = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .filter(|rest| {
                !rest.is_empty()
                    && !rest.contains(['/', '?', '#', '@'])
                    && !rest.chars().any(char::is_whitespace)
            });
        if authority.is_none() {
            return Err(malformed("DC API origin must be a bare HTTP(S) origin"));
        }
    }
    let leaf = chain_der
        .first()
        .ok_or_else(|| malformed("certificate chain is empty"))?;
    let client_id = match (&cfg.caller_client_id, &cfg.client_id) {
        // The caller-supplied client_id wins (the aud binding): the
        // acceptance gate reads the KB's aud as the consignment
        // session's id — the exact analogue of the caller_nonce below.
        (Some(caller), _) => caller.clone(),
        (None, Some(id)) => {
            if !(id.starts_with("x509_san_dns:") || id.starts_with("semantic_id:")) {
                return Err(malformed("unsupported explicit client_id scheme"));
            }
            id.clone()
        }
        (None, None) => x509_hash_client_id(leaf),
    };

    // The per-transaction ephemeral encryption key (V-14): the curve
    // follows the configuration — P-256 (the German guidelines'
    // explicit mandate, the default) or P-384 (the P-384-minimum
    // deployments). The private key is sealed with the session; the
    // published half rides client_metadata.jwks.
    let curve = cfg.response_encryption_curve.as_deref().unwrap_or("P-256");
    if !matches!(curve, "P-256" | "P-384") {
        return Err(malformed(
            "response_encryption_curve must be P-256 or P-384",
        ));
    }
    let mut enc_key = jose_rs::jwk::generate_ec(curve)?;
    enc_key.alg = Some("ECDH-ES".into());
    enc_key.use_ = Some("enc".into());
    enc_key.kid = Some(random_token());
    let mut enc_pub = enc_key.to_public_jwk();
    enc_pub.alg = Some("ECDH-ES".into());

    // TS12 §4.2: each entry carries its own hashes_alg member — the
    // entry is the self-describing unit on the wire. The deployment's
    // armed entries are base64url strings; the alg member is injected
    // into each entry's decoded object, and the re-encoded string is
    // what the wallet receives and hashes.
    let served_transaction_data: Vec<String> = if cfg.transaction_data.is_empty() {
        Vec::new()
    } else {
        use base64::Engine as _;
        // The DCQL query's credential ids — OpenID4VP §5.1: each entry's
        // credential_ids must reference a credential the query actually
        // asks for. Arming a mismatched entry would produce a request
        // every conformant wallet must refuse (§8.5
        // `invalid_transaction_data`); the misconfiguration must surface
        // at arm, before the user scans the QR code.
        let query_ids: std::collections::BTreeSet<String> = cfg
            .dcql_query
            .get("credentials")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("id").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        let mut served = Vec::with_capacity(cfg.transaction_data.len());
        for entry in &cfg.transaction_data {
            // Classify before validating: this arm's DCQL query asks for a
            // set of credential ids, and a backend-wide transaction_data
            // list carries the entries of EVERY preset. An entry is
            // served only when every credential id it names is one this
            // query asks for — fully covered. Other presets' entries
            // (and entries whose ids span credentials this request does
            // not ask for) belong to their own arms and are skipped:
            // their §4.2 validation surfaces on the arm that serves
            // them. A malformed entry of another preset must not break
            // this arm — but everything an arm SERVES is fully
            // validated, so nothing unvalidated reaches a wallet.
            let decoded = match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(entry) {
                Ok(decoded) => decoded,
                Err(_) => continue, // unclassifiable: another preset's or broken — never served here
            };
            let mut object: serde_json::Value = match serde_json::from_slice(&decoded) {
                Ok(object) => object,
                Err(_) => continue, // same: unclassifiable, skipped
            };
            // #148: every member of credential_ids must be a non-empty
            // string BEFORE classification — a mixed array must not
            // ride to the wallet half-validated.
            let ids: Vec<String> = object
                .get("credential_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let all_strings = object
                .get("credential_ids")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().all(|v| v.as_str().is_some()))
                .unwrap_or(false);
            if !all_strings {
                // The array carries a non-string member: the entry is
                // unclassifiable (it cannot be attributed to any query
                // without reading values this verifier cannot compare),
                // so it skips rather than rides half-validated.
                continue;
            }
            let covered = !ids.is_empty() && ids.iter().all(|id| query_ids.contains(id));
            if !covered {
                continue; // another arm's entry (or an unclassifiable one) — not served
            }
            // TS12 §4.2: every member of a SERVED entry is REQUIRED. A
            // decoded non-object (a JSON string or array) carries no
            // `type`, so the member checks below refuse every wrong
            // shape — the entry is the self-describing unit on the wire.
            if !object.get("type").map(|v| v.is_string()).unwrap_or(false) {
                return Err(malformed(
                    "a transaction_data entry's type must be a string (TS12 §4.2)",
                ));
            }
            // The alg is validated BEFORE injection: removing the member
            // must refuse the arm, not be silently healed.
            let alg_ok = object
                .get("transaction_data_hashes_alg")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().any(|v| v == &json!("sha-256")))
                .unwrap_or(false);
            if !alg_ok {
                return Err(malformed(
                    "a transaction_data entry's transaction_data_hashes_alg must name sha-256 (TS12 §4.2)",
                ));
            }
            if object
                .get("payload")
                .map(|v| !v.is_object())
                .unwrap_or(true)
            {
                return Err(malformed(
                    "a transaction_data entry's payload must be a JSON object (TS12 §4.2)",
                ));
            }
            object["transaction_data_hashes_alg"] = json!(["sha-256"]);
            let re_encoded = serde_json::to_vec(&object).map_err(|e| {
                malformed(format!(
                    "a transaction_data entry cannot be re-encoded: {e}"
                ))
            })?;
            served.push(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(re_encoded));
        }
        served
    };
    let session = Session {
        client_id: client_id.clone(),
        nonce: cfg.caller_nonce.clone().unwrap_or_else(random_token),
        state: random_token(),
        response_uri: cfg.response_uri.clone(),
        dcql_query: cfg.dcql_query.clone(),
        expires_at: now + cfg.ttl_secs,
        enc_key,
        response_mode: response_mode.to_owned(),
        dc_api_origin: dc_api_origin.map(str::to_owned),
        // TS12: the served entries — verification re-checks the wallet's
        // transaction_data_hashes against exactly these.
        transaction_data: served_transaction_data.clone(),
    };

    let mdoc_requested = cfg
        .dcql_query
        .get("credentials")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|query| query.get("format").and_then(Value::as_str) == Some("mso_mdoc"));
    let vp_formats_supported = cfg.vp_formats_supported.clone().unwrap_or_else(|| {
        if mdoc_requested {
            json!({
                "dc+sd-jwt": { "sd-jwt_alg_values": ["ES256", "ES384"], "kb-jwt_alg_values": ["ES256", "ES384"] },
                "mso_mdoc": { "issuerauth_alg_values": [-7, -35], "deviceauth_alg_values": [-7, -35] }
            })
        } else {
            json!({
                "dc+sd-jwt": { "sd-jwt_alg_values": ["ES256", "ES384"], "kb-jwt_alg_values": ["ES256", "ES384"] }
            })
        }
    });
    let mut payload = json!({
        "iat": now,
        "exp": session.expires_at,
        "aud": REQUEST_AUD,
        "client_id": client_id,
        "response_type": "vp_token",
        "response_mode": response_mode,
        "nonce": session.nonce,
        "state": session.state,
        "dcql_query": cfg.dcql_query,
        // OpenID4VP 1.0 response encryption: the final spec's
        // client_metadata defines exactly `jwks`,
        // `encrypted_response_enc_values_supported`, and
        // `vp_formats_supported`, and this verifier's output policy
        // is to send exactly those three. The response JWE's alg MUST
        // equal the chosen jwks key's `alg` member (ECDH-ES, set
        // when the key is minted); the enc comes from
        // `encrypted_response_enc_values_supported` (A128GCM is the
        // spec's default; the request advertises it anyway). The
        // JARM client-registration names
        // `authorization_encrypted_response_alg` and
        // `authorization_encrypted_response_enc` appear nowhere in
        // the final spec text: the 2024 draft clarified by
        // openid/OpenID4VP#233 still listed them as permitted
        // client_metadata members — the placement the deployed
        // wallet implements — and the final spec removed them. The
        // OIDF suite certifies the final text: its
        // VP1FinalCheckForUnexpectedParametersInVpClientMetadata
        // flags unknown client_metadata members (9 of 14 modules
        // failed while this branch carried the JARM names there).
        // `process_response` still insists on the JWE in the `.jwt`
        // modes, so a wallet implementing the draft placement —
        // gating on the legacy names and otherwise answering with a
        // plain vp_token — is refused until it reads the key's
        // `alg` and the advertised enc values instead.
        // The enc-values invitation rides ONLY the encrypted modes: a
        // plain `direct_post` request must NOT advertise
        // `encrypted_response_enc_values_supported` (a wallet would
        // encrypt against the mode's instruction). The `jwks` stays in
        // every mode — the mdoc session transcript's thumbprint resolves
        // from it.
        "client_metadata": if response_mode.ends_with(".jwt") {
            json!({
                "jwks": { "keys": [enc_pub] },
                "encrypted_response_enc_values_supported": ["A128GCM", "A256GCM"],
                "vp_formats_supported": vp_formats_supported,
            })
        } else {
            json!({
                "jwks": { "keys": [enc_pub] },
                "vp_formats_supported": vp_formats_supported,
            })
        },
    });
    if let Some(origin) = dc_api_origin {
        payload["expected_origins"] = json!([origin]);
    } else {
        payload["response_uri"] = json!(cfg.response_uri);
    }
    // TS12: the transaction-data entries ride the signed request — the
    // wallet validates them, displays them, and binds each entry's
    // original base64url string into its KB's transaction_data_hashes.
    // The alg the verifier will accept at verification is named
    // alongside (sha-256 — the only alg this verifier verifies).
    if !served_transaction_data.is_empty() {
        payload["transaction_data"] = json!(served_transaction_data.clone());
    }
    // The 472-2 EAAP profile's registrar surface (RO-01): when the
    // deployment configures a registrar dataset and/or a WRPRC, the
    // request object carries `verifier_info` — parsed strictly at arm, so
    // a malformed WRPRC fails the arm rather than riding a request the
    // wallet can only reject. Unconfigured, the member is absent and the
    // request is byte-identical to the pre-EAAP shape.
    if let Some(wrprc) = &cfg.wrprc {
        crate::wrprc::parse_wrprc(wrprc, now)?;
    }
    if let Some(elements) =
        crate::wrprc::build_verifier_info(cfg.verifier_info.as_ref(), cfg.wrprc.as_deref())?
    {
        payload["verifier_info"] = elements;
    }
    let mut header = JoseHeader::new(alg);
    header.typ = Some("oauth-authz-req+jwt".into());
    header.x5c = Some(chain_der.iter().map(|d| B64.encode(d)).collect());
    let opts = SignOptions::new().with_key_reference_headers(true);
    let jar = sign_with_options(
        signer,
        &serde_json::to_vec(&payload).unwrap(),
        &header,
        &opts,
    )?;
    Ok((jar, session))
}

/// Validate the DCQL subset this verifier can actually evaluate. User-authored
/// queries are rejected at request time rather than producing a request whose
/// response can only fail later.
pub fn validate_dcql_query(query: &Value) -> Result<()> {
    let root = query
        .as_object()
        .ok_or_else(|| malformed("dcql_query must be an object"))?;
    if root.contains_key("credential_sets") {
        return Err(policy("credential_sets are not supported"));
    }
    if root.keys().any(|k| k != "credentials") {
        return Err(policy("unsupported dcql_query member"));
    }
    let credentials = root
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("dcql_query without credentials"))?;
    if credentials.is_empty() {
        return Err(policy("dcql_query must request a credential"));
    }
    if credentials
        .iter()
        .any(|query| query.get("format").and_then(Value::as_str) == Some("zkp_req"))
    {
        if credentials.len() != 1 {
            return Err(policy("zkp_req must be the only credential query"));
        }
        let metadata = serde_json::json!({
            "vp_formats_supported": {
                "zkp_req": {"system_id_values": ["urn:circuits:longfellow:nym_auth:v1"]}
            }
        });
        let plan = siros_dc_matcher_core::zkp_req::plan(
            &credentials[0].to_string(),
            Some(&metadata.to_string()),
        )
        .map_err(|e| Error::Policy(format!("zkp_req query: {}", e.code())))?;
        siros_dc_matcher_core::zkp_req::unsatisfiable(&plan).map_err(|e| {
            Error::Policy(format!("zkp_req query cannot be satisfied: {}", e.code()))
        })?;
        return Ok(());
    }
    let mut credential_ids = std::collections::BTreeSet::new();
    for query in credentials {
        let query = query
            .as_object()
            .ok_or_else(|| malformed("credential query must be an object"))?;
        if query
            .keys()
            .any(|k| !matches!(k.as_str(), "id" | "format" | "meta" | "claims" | "multiple"))
        {
            return Err(policy("unsupported credential query member"));
        }
        let format = query
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("credential query without format"))?;
        if !matches!(format, "dc+sd-jwt" | "mso_mdoc") {
            return Err(policy("only dc+sd-jwt and mso_mdoc are supported"));
        }
        match query.get("id").and_then(Value::as_str) {
            Some(id) if !id.is_empty() && credential_ids.insert(id) => {}
            Some(_) => return Err(policy("duplicate or empty credential query id")),
            _ => return Err(malformed("credential query without id")),
        }
        if let Some(meta) = query.get("meta") {
            let meta = meta
                .as_object()
                .ok_or_else(|| malformed("credential meta must be an object"))?;
            let expected_meta = match format {
                "dc+sd-jwt" => "vct_values",
                "mso_mdoc" => "doctype_value",
                _ => unreachable!(),
            };
            if meta.keys().any(|k| k != expected_meta) {
                return Err(policy("unsupported credential meta member"));
            }
        }
        if format == "mso_mdoc"
            && query
                .get("meta")
                .and_then(|meta| meta.get("doctype_value"))
                .and_then(Value::as_str)
                .filter(|doctype| !doctype.is_empty())
                .is_none()
        {
            return Err(malformed("mdoc query without doctype_value"));
        }
        // OpenID4VP 1.0 §6.4.1 ("Selecting Claims"): an absent `claims`
        // member means the Verifier is requesting NO claims that are
        // selectively disclosable — a compliant wallet returns only the
        // mandatory claims, and the verifier has nothing to map. That is
        // almost always an operator error, so it is rejected here instead of
        // arming a request whose response can only be empty. An explicit
        // `claims = []` — the deliberate proof-of-possession ask — remains
        // valid, as do `zkp_req` queries, whose request shape is `_req`.
        if !query.contains_key("claims") {
            return Err(policy(
                "credential query without claims requests no selectively \
                 disclosable claims (OpenID4VP 1.0 section 6.4.1); list the \
                 claims to request, or set claims = [] to deliberately \
                 request only the mandatory claims",
            ));
        }
        if query.get("claims").is_some_and(|claims| !claims.is_array()) {
            return Err(malformed("claims must be an array"));
        }
        if let Some(values) = query.get("meta").and_then(|meta| meta.get("vct_values")) {
            let values = values
                .as_array()
                .ok_or_else(|| malformed("vct_values must be an array"))?;
            if values.is_empty() || values.iter().any(|v| v.as_str().is_none()) {
                return Err(malformed("vct_values must contain strings"));
            }
        }
        if query
            .get("multiple")
            .is_some_and(|multiple| multiple.as_bool().is_none())
        {
            return Err(malformed("multiple must be boolean"));
        }
        for claim in query
            .get("claims")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let claim = claim
                .as_object()
                .ok_or_else(|| malformed("claim must be an object"))?;
            if claim
                .keys()
                .any(|k| !matches!(k.as_str(), "path" | "id" | "values"))
            {
                return Err(policy("unsupported claim member"));
            }
            let path = claim
                .get("path")
                .and_then(Value::as_array)
                .ok_or_else(|| malformed("claim without path"))?;
            if path.is_empty()
                || path.iter().enumerate().any(|(index, segment)| {
                    segment.is_null() && index + 1 != path.len()
                        || (!segment.is_null() && segment.as_str().is_none())
                })
            {
                return Err(policy(
                    "claim paths need string segments and an optional trailing null array selector",
                ));
            }
            if format == "mso_mdoc"
                && (path.len() != 2 || path.iter().any(|segment| segment.as_str().is_none()))
            {
                return Err(policy(
                    "mdoc claim paths need namespace and element identifier",
                ));
            }
            if let Some(values) = claim.get("values") {
                if !values.is_array() {
                    return Err(malformed("claim values must be an array"));
                }
            }
        }
    }
    Ok(())
}

/// Minimal DCQL evaluation for `dc+sd-jwt`: format, `vct_values`, claim paths
/// (string segments only) and optional `values`. Anything else fails closed.
fn dcql_match(query: &Value, v: &CryptoVerified) -> Result<()> {
    if let Some(vals) = query.pointer("/meta/vct_values") {
        let vals = vals
            .as_array()
            .ok_or_else(|| malformed("vct_values must be an array"))?;
        if !vals.iter().any(|x| x.as_str() == Some(v.vct.as_str())) {
            return Err(policy("credential vct is not in vct_values"));
        }
    }
    for claim in query
        .get("claims")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = claim
            .get("path")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("claim without path"))?;
        let root = Value::Object(v.claims.clone());
        let mut current = vec![&root];
        for segment in path {
            let mut next = Vec::new();
            for value in current {
                if segment.is_null() {
                    let items = value
                        .as_array()
                        .ok_or_else(|| policy("claim array selector used on a non-array"))?;
                    next.extend(items.iter());
                } else {
                    let name = segment
                        .as_str()
                        .ok_or_else(|| policy("invalid claim path segment"))?;
                    next.push(value.get(name).ok_or_else(|| {
                        policy(format!("requested claim {name} was not disclosed"))
                    })?);
                }
            }
            if next.is_empty() {
                return Err(policy("requested claim path has no values"));
            }
            current = next;
        }
        if let Some(vals) = claim.get("values").and_then(Value::as_array) {
            if !current.iter().any(|value| vals.contains(value)) {
                return Err(policy("claim value is not among the requested values"));
            }
        }
    }
    Ok(())
}

fn mdoc_match(query: &Value, verified: &crate::mdoc::MdocVerified) -> Result<()> {
    if query.get("format").and_then(Value::as_str) != Some("mso_mdoc") {
        return Err(policy("credential is not an mdoc"));
    }
    let doctype = query
        .get("meta")
        .and_then(|meta| meta.get("doctype_value"))
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("mdoc query without doctype_value"))?;
    if doctype != verified.doc_type {
        return Err(policy("credential doctype is not requested"));
    }
    for claim in query
        .get("claims")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = claim
            .get("path")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("claim without path"))?;
        if path.len() != 2 {
            return Err(policy(
                "mdoc claim paths need namespace and element identifier",
            ));
        }
        let namespace = path[0]
            .as_str()
            .ok_or_else(|| policy("mdoc namespace must be a string"))?;
        let element = path[1]
            .as_str()
            .ok_or_else(|| policy("mdoc element identifier must be a string"))?;
        let value = verified
            .elements
            .get(namespace)
            .and_then(|elements| elements.get(element))
            .ok_or_else(|| {
                policy(format!(
                    "requested mdoc claim {namespace}/{element} was not released"
                ))
            })?;
        if let Some(expected) = claim.get("values").and_then(Value::as_array) {
            let actual = cbor_to_json(value)?;
            if !expected.contains(&actual) {
                return Err(policy("mdoc claim value is not among the requested values"));
            }
        }
    }
    Ok(())
}

/// Apply the OpenID4VP response policy before handing the authenticated
/// decryption to jose-rs. In particular, reject excessive ciphertext before
/// key operations; jose-rs's one-shot JWK API does not take a plaintext limit.
fn decrypt_response(session: &Session, jwe: &str) -> Result<(Vec<u8>, JoseHeader)> {
    if jwe.len() > MAX_RESPONSE_JWE {
        return Err(policy("response token too large"));
    }
    let parts: Vec<&str> = jwe.split('.').collect();
    if parts.len() != 5 {
        return Err(malformed("JWE compact serialization needs 5 parts"));
    }
    if !parts[1].is_empty() {
        return Err(malformed(
            "ECDH-ES direct agreement must have an empty encrypted key",
        ));
    }

    // Check the exact protected bytes before typed decoding; repeated member
    // names are never accepted, even when values are equal. Parsing the small
    // header directly also keeps jose-rs's global compact-token default out of
    // this explicitly bounded application path.
    let protected_bytes = b64u_decode(parts[0])?;
    crate::json_strict::from_slice(&protected_bytes)?;
    let header: JoseHeader = serde_json::from_slice(&protected_bytes)
        .map_err(|e| malformed(format!("bad JWE header: {e}")))?;
    if header.alg != "ECDH-ES" {
        return Err(policy("response alg must be ECDH-ES"));
    }
    let enc = header.enc.as_deref().unwrap_or_default();
    if !matches!(enc, "A128GCM" | "A256GCM") {
        return Err(policy("unsupported response enc in protected header"));
    }
    if header.crit.is_some() || header.extra.contains_key("zip") {
        return Err(policy("unsupported response header parameter"));
    }
    if header
        .extra
        .get("epk")
        .and_then(Value::as_object)
        .is_some_and(|epk| epk.contains_key("d"))
    {
        return Err(policy("epk must not contain private key material"));
    }
    let iv = b64u_decode(parts[2])?;
    let ciphertext = b64u_decode(parts[3])?;
    let tag = b64u_decode(parts[4])?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err(malformed("invalid AES-GCM IV or tag length"));
    }
    let iv: [u8; 12] = iv
        .try_into()
        .map_err(|_| malformed("invalid AES-GCM IV length"))?;
    if ciphertext.len() > MAX_RESPONSE_PLAINTEXT {
        return Err(policy("response ciphertext exceeds policy limit"));
    }

    let cek = response_cek(&session.enc_key, &header, enc)?;
    let mut authenticated = ciphertext;
    authenticated.extend_from_slice(&tag);
    let aad = parts[0].as_bytes();
    let nonce = Nonce::from(iv);
    let plaintext = match enc {
        "A128GCM" => Aes128Gcm::new_from_slice(&cek)
            .map_err(|_| integrity("invalid AES-128 key"))?
            .decrypt(
                &nonce,
                Payload {
                    msg: &authenticated,
                    aad,
                },
            ),
        "A256GCM" => Aes256Gcm::new_from_slice(&cek)
            .map_err(|_| integrity("invalid AES-256 key"))?
            .decrypt(
                &nonce,
                Payload {
                    msg: &authenticated,
                    aad,
                },
            ),
        _ => unreachable!("enc was checked above"),
    }
    .map_err(|_| integrity("response JWE authentication failed"))?;
    if plaintext.len() > MAX_RESPONSE_PLAINTEXT {
        return Err(policy("response plaintext exceeds policy limit"));
    }
    Ok((plaintext, header))
}

/// Derive the content-encryption key with jose-rs's validated JWK agreement
/// and Concat KDF. Compact-token parsing stays above this primitive boundary.
pub(crate) fn response_cek(
    recipient: &Jwk,
    header: &JoseHeader,
    enc: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let epk = header
        .extra
        .get("epk")
        .cloned()
        .ok_or_else(|| malformed("missing epk"))?;
    let epk: Jwk = serde_json::from_value(epk).map_err(|e| malformed(format!("bad epk: {e}")))?;
    if epk.d.is_some() {
        return Err(policy("epk must not contain private key material"));
    }
    let recipient = agreement_key(recipient)?;
    let ephemeral = peer_key(&epk)?;
    let key_len = match enc {
        "A128GCM" => 16,
        "A256GCM" => 32,
        _ => return Err(policy("unsupported response enc")),
    };
    let apu = header.extra.get("apu").and_then(Value::as_str);
    let apv = header.extra.get("apv").and_then(Value::as_str);
    recipient
        .derive_key(&ephemeral, enc, apu, apv, key_len)
        .map_err(Error::Jose)
}

/// A wallet response that decrypted, is addressed to this session, and carries its state.
/// A shape-validated, decrypted wallet response — NOT a verified one.
///
/// **The claims contract (the siros-vc audit, 2026-12-14):** this type
/// deliberately exposes NO claims accessor. The envelope checks it ran
/// (decryption, the response mode, `state`, the unrequested-credential
/// and cardinality shapes) answer nothing about the issuer's signature,
/// the disclosures, the holder binding, or the trust — and this type
/// must never answer questions about the credential's CONTENT. The only
/// legitimate consumers are the discovery hints (key resolution input —
/// reading `iss`/`kid`/`alg` labels to preload keys, never accepting
/// them) and [`process_opened_response`], which runs the full
/// verification before a single claim exists. A caller that opens a
/// response and skips the verify holds an opaque token and nothing
/// more; a claims extractor on this type would be the vc-stack's
/// direct-post bug (an unverified mdoc logging in) rebuilt here.
pub struct OpenedResponse {
    /// The `vp_token` object, parsed with repeated member names refused.
    pub vp_token: serde_json::Map<String, Value>,
}

impl OpenedResponse {
    /// The `vp_token` as JSON text, for validators that take text. Repeated
    /// names were refused when it was parsed, so nothing is lost by serializing.
    pub fn vp_token_text(&self) -> String {
        Value::Object(self.vp_token.clone()).to_string()
    }
}

/// Decrypt a `direct_post.jwt` response and perform the format-independent
/// request, key, error, state, and `vp_token` checks.
pub fn open_response(session: &Session, jwe: &str, now: i64) -> Result<OpenedResponse> {
    if now >= session.expires_at {
        return Err(policy("request has expired"));
    }
    // #140: the response mode binds the split path too — a session
    // armed with a plain response_mode (direct_post) must not accept
    // an encrypted response here. The guard mirrors process_response's
    // one-shot check; process_opened_response stays the recheck for
    // embeds that skip open_response.
    if session.response_mode != "direct_post.jwt" && session.response_mode != "dc_api.jwt" {
        return Err(policy("this request does not permit an encrypted response"));
    }
    let (plaintext, protected) = decrypt_response(session, jwe)?;
    if protected.kid.as_deref() != session.enc_key.kid.as_deref() {
        return Err(integrity("response was encrypted to a different key"));
    }
    let body = crate::json_strict::from_slice(&plaintext)
        .map_err(|e| malformed(format!("response is not JSON: {e}")))?;
    if let Some(err) = body.get("error") {
        return Err(policy(format!("wallet returned an error: {err}")));
    }
    // The state binding, per channel (siros-vc#156's decision, mirrored):
    // the direct_post modes REQUIRE state — the body's state must equal the
    // session's. The DC API form carries none: the session is identified by
    // the response's own encryption (this JWE was decryptable only with
    // THIS session's key — the kid check above — and the request armed with
    // a recorded origin). A DC API body that DOES carry state still has to
    // match it; only its absence is tolerated, and only on the DC API mode.
    if session.response_mode == "dc_api.jwt" {
        if let Some(state) = body.get("state").and_then(Value::as_str) {
            if state != session.state {
                return Err(integrity("state mismatch"));
            }
        }
    } else if body.get("state").and_then(Value::as_str) != Some(session.state.as_str()) {
        return Err(integrity("state mismatch"));
    }
    let vp_token = body
        .get("vp_token")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| malformed("missing vp_token object"))?;
    let opened = OpenedResponse { vp_token };
    // The shape validates HERE (issue #83, the security report's third
    // finding): no unrequested credential id, no wrong cardinality, no
    // non-string presentation ever leaves the open — the network
    // discovery a caller drives from the opened value can never be
    // steered by a response that failed these checks. The adapter's
    // post-open recheck stays for embeds that bypass open_response.
    validate_response_shape(session, &opened)?;
    Ok(opened)
}

/// Process the wallet's `direct_post.jwt` response (the `response` form value).
pub fn process_response(
    session: &Session,
    jwe: &str,
    now: i64,
    resolver: &dyn IssuerKeyResolver,
) -> Result<Vec<PresentationResult>> {
    if session.response_mode != "direct_post.jwt" && session.response_mode != "dc_api.jwt" {
        return Err(policy(format!(
            "a `response` JWE answers only the encrypted modes; this request is {}",
            session.response_mode
        )));
    }
    let opened = open_response(session, jwe, now)?;
    process_opened_response(session, opened, now, resolver)
}

/// Process the wallet's PLAIN `direct_post` response (OID4VP's
/// unencrypted mode): the wallet returned the `vp_token` + `state` form
/// in the clear. The checks — the mode guard (a plain body answers only
/// the plain mode), expiry, the wallet-error short-circuit, the state
/// match, the credential walk, the key-binding window — are every check
/// the encrypted modes make, with only the JWE layer absent. The modes
/// never cross: a plain body to an encrypted session refuses here, and a
/// JWE to a plain session refuses in [`process_response`].
pub fn process_response_plain(
    session: &Session,
    body: &[u8],
    now: i64,
    resolver: &dyn IssuerKeyResolver,
) -> Result<Vec<PresentationResult>> {
    if session.response_mode != "direct_post" {
        return Err(policy(format!(
            "a plain `vp_token` answers only the plain direct_post mode; this request is {}",
            session.response_mode
        )));
    }
    if now >= session.expires_at {
        return Err(policy("request has expired"));
    }
    let value: Value = crate::json_strict::from_slice(body)
        .map_err(|e| malformed(format!("response is not JSON: {e}")))?;
    if let Some(err) = value.get("error") {
        return Err(policy(format!("wallet returned an error: {err}")));
    }
    if value.get("state").and_then(Value::as_str) != Some(session.state.as_str()) {
        return Err(integrity("state mismatch"));
    }
    let vp_token = value
        .get("vp_token")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| malformed("missing vp_token object"))?;
    process_opened_response(session, OpenedResponse { vp_token }, now, resolver)
}

/// Process an already-opened response: the same checks [`process_response`]
/// applies after decrypting, for hosts that opened the envelope once — on
/// the blocking pool, under the same permit that bounds the rest of the
/// verification — and need the opened value back for work of their own
/// between the open and the verification. The request-expiry guard runs
/// again here so splitting the pipeline cannot outlive the request the
/// same envelope answered.
/// Validate the decrypted response's SHAPE against the session's
/// query, before any network fetch is driven by its contents: the
/// `vp_token` object's credential ids must be exactly the query's ids
/// (each requested one present, nothing unrequested), and each
/// credential's presentations must be a non-empty array of strings
/// with the query's `multiple` rule respected.
///
/// This is the pre-discovery half of [`process_opened_response`]'s
/// checks, extracted so the network path (the issuer-key discovery)
/// runs only on responses that already passed it: an unauthenticated
/// junk response that names slow issuers under the kid/JWKS profile
/// must be refused here, holding no verification slot and fetching
/// nothing (the security report's third finding).
pub fn validate_response_shape(session: &Session, opened: &OpenedResponse) -> Result<()> {
    let vp = &opened.vp_token;
    if session.dcql_query.get("credential_sets").is_some() {
        return Err(policy("credential_sets are not supported in the spike"));
    }
    let queries = session
        .dcql_query
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("dcql_query without credentials"))?;
    let find = |id: &str| {
        queries
            .iter()
            .find(|q| q.get("id").and_then(Value::as_str) == Some(id))
    };
    // Nothing unrequested (the network fetch below must never be driven
    // by a credential id the query did not ask for).
    for id in vp.keys() {
        if find(id).is_none() {
            return Err(policy(format!(
                "vp_token contains unrequested credential id {id}"
            )));
        }
    }
    // Everything requested is present, in the query's own shape.
    for q in queries {
        let id = q
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("credential query without id"))?;
        let list = vp
            .get(id)
            .and_then(Value::as_array)
            .ok_or_else(|| policy(format!("required credential {id} is missing")))?;
        let multiple = q.get("multiple").and_then(Value::as_bool).unwrap_or(false);
        if list.is_empty() || (!multiple && list.len() != 1) {
            return Err(policy(format!("wrong number of presentations for {id}")));
        }
        for item in list {
            if item.as_str().is_none() {
                return Err(malformed("presentation must be a string"));
            }
        }
    }
    Ok(())
}

pub fn process_opened_response(
    session: &Session,
    opened: OpenedResponse,
    now: i64,
    resolver: &dyn IssuerKeyResolver,
) -> Result<Vec<PresentationResult>> {
    if now >= session.expires_at {
        return Err(policy("request has expired"));
    }
    // The shape validation (the pre-discovery checks) already ran on the
    // network path; this is the depth re-check for direct embeds that
    // skipped it.
    validate_response_shape(session, &opened)?;
    let vp = &opened.vp_token;
    let queries = session
        .dcql_query
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("dcql_query without credentials"))?;
    let audience = session.holder_binding_audience();
    let params = VerifyParams::new(
        now,
        HolderBinding::Required {
            aud: &audience,
            nonce: &session.nonce,
            max_age_secs: 300,
            transaction_data: &session.transaction_data,
            expected_response_mode: &session.response_mode,
        },
    );
    let mut out = Vec::new();
    for q in queries {
        let id = q
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("credential query without id"))?;
        let list = vp
            .get(id)
            .and_then(Value::as_array)
            .ok_or_else(|| policy(format!("required credential {id} is missing")))?;
        for item in list {
            let presentation = item
                .as_str()
                .ok_or_else(|| malformed("presentation must be a string"))?;
            match q.get("format").and_then(Value::as_str) {
                Some("dc+sd-jwt") => {
                    let verified = sdjwt::verify(presentation, resolver, &params)?;
                    dcql_match(q, &verified)?;
                    out.push(PresentationResult {
                        credential_id: id.to_owned(),
                        verified: VerifiedCredential::SdJwt(Box::new(verified)),
                    });
                }
                Some("mso_mdoc") => {
                    let response = b64u_decode(presentation)?;
                    let doctype = q
                        .get("meta")
                        .and_then(|meta| meta.get("doctype_value"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| malformed("mdoc query without doctype_value"))?;
                    let expected = [doctype];
                    let mut documents = crate::mdoc::verify_device_response(
                        &response,
                        &crate::mdoc::Params {
                            session_transcript_bytes: &session.mdoc_session_transcript_bytes()?,
                            now,
                            device_auth: crate::mdoc::DeviceKeyAuth::SignatureOnly,
                            expected_doc_types: Some(&expected),
                        },
                    )?;
                    if documents.len() != 1 {
                        return Err(policy(
                            "mdoc response must contain exactly one document per token",
                        ));
                    }
                    let verified = documents.remove(0);
                    mdoc_match(q, &verified)?;
                    out.push(PresentationResult {
                        credential_id: id.to_owned(),
                        verified: VerifiedCredential::Mdoc(Box::new(verified)),
                    });
                }
                _ => return Err(policy("only dc+sd-jwt and mso_mdoc are supported")),
            }
        }
    }
    Ok(out)
}

/// A software signer from a private JWK, for tests and development.
pub fn software_signer(jwk: &Jwk) -> Result<kryptering::SoftwareSigner> {
    // The alg follows the key: an explicit `alg` label wins; otherwise the
    // curve decides (P-256 → ES256, P-384 → ES384) — the signing key's
    // own material is the truth, not a label a config pinned.
    let alg = match jwk.alg.as_deref() {
        Some(alg) => jose_rs::JwsAlgorithm::from_str(alg)?,
        None => match jwk.crv.as_deref() {
            Some("P-384") => jose_rs::JwsAlgorithm::from_str("ES384")?,
            _ => jose_rs::JwsAlgorithm::from_str("ES256")?,
        },
    };
    let key = jose_rs::jwk::jwk_to_signature_key(jwk, alg, jose_rs::JwkOp::Sign)?;
    Ok(kryptering::SoftwareSigner::new(alg.to_crypto()?, key)
        .map_err(jose_rs::JoseError::Crypto)?)
}
#[cfg(test)]
mod handover_tests {
    use super::*;

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let text = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }

    fn unwrap_tag24(bytes: &[u8]) -> Vec<u8> {
        let value: ciborium::Value = ciborium::from_reader(bytes).unwrap();
        let ciborium::Value::Tag(24, inner) = value else {
            panic!("expected tag 24")
        };
        let ciborium::Value::Bytes(inner) = *inner else {
            panic!("expected bytes")
        };
        inner
    }

    #[test]
    fn redirect_handover_matches_the_independent_vector() {
        let bare = mdoc_transcript_parts(
            "direct_post.jwt",
            "x509_san_dns:verifier.example.com",
            "n-0S6_WzA2Mj",
            "https://verifier.example.com/verification/oidc-direct_post",
            None,
            (0u8..32).collect(),
        )
        .unwrap();
        let expected = hex("83f6f682714f70656e494434565048616e646f7665725820dc5f031d92b231a269c07fb280c2041f7366da8ded7d461dfa176a80ca76705e");
        assert_eq!(unwrap_tag24(&bare), expected);
    }

    #[test]
    fn dc_api_handover_matches_the_independent_vector() {
        let bare = mdoc_transcript_parts(
            "dc_api.jwt",
            "x509_hash:not-the-origin",
            "pOA0oqEAhLnqug2r7Ve4tQ",
            "https://verifier.example/not-the-response-uri",
            Some("https://verifier.example"),
            vec![0x11; 32],
        )
        .unwrap();
        let expected = hex("83f6f682764f70656e4944345650444341504948616e646f766572582098a74db4c57a62c35763573aa80ce0583c9556e27bddca7c7172eaf38285fd4c");
        assert_eq!(unwrap_tag24(&bare), expected);
    }

    #[test]
    fn dc_api_requires_an_origin() {
        assert!(mdoc_transcript_parts(
            "dc_api.jwt",
            "client",
            "nonce",
            "https://verifier.example/response",
            None,
            vec![0; 32],
        )
        .is_err());
    }
}
