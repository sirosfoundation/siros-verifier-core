//! SD-JWT (RFC 9901) and SD-JWT VC verification.
//!
//! This is the *format layer*: given a presentation and a way to obtain the
//! issuer's key, it checks signatures, disclosures, holder binding and
//! registered claims, and returns [`CryptoVerified`]. It never decides whether
//! the issuer is trusted. That is the trust layer's job, and the returned
//! [`IssuerEvidence`] carries what that layer needs (key, `x5c` chain, `iss`).
//!
//! Sans-IO: the caller supplies `now`; nothing here reads a clock or the network.

use crate::error::{integrity, malformed, policy};
use crate::{b64u, b64u_decode, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use jose_rs::jwk::Jwk;
use jose_rs::{jws, JoseHeader};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{HashMap, HashSet};
use x509_cert::der::{Decode, Encode};

const MAX_DISCLOSURES: usize = 1000;
const MAX_DEPTH: usize = 32;
const MAX_INPUT: usize = 512 * 1024;

/// Claims that must stay in the clear in an SD-JWT VC.
const NOT_DISCLOSABLE: &[&str] = &[
    "iss",
    "nbf",
    "exp",
    "cnf",
    "vct",
    "vct#integrity",
    "status",
    "_sd_alg",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha-256",
            HashAlg::Sha384 => "sha-384",
            HashAlg::Sha512 => "sha-512",
        }
    }
    fn from_name(s: &str) -> Result<Self> {
        match s {
            "sha-256" => Ok(HashAlg::Sha256),
            "sha-384" => Ok(HashAlg::Sha384),
            "sha-512" => Ok(HashAlg::Sha512),
            other => Err(policy(format!("unsupported _sd_alg {other}"))),
        }
    }
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
    pub fn digest_b64u(self, data: &[u8]) -> String {
        b64u(&self.digest(data))
    }
}

/// What the trust layer needs to know about the issuer's signing key.
#[derive(Clone, Debug)]
pub struct IssuerEvidence {
    pub iss: String,
    pub alg: String,
    pub kid: Option<String>,
    /// DER certificates from the `x5c` header, leaf first. Empty if absent.
    pub x5c_der: Vec<Vec<u8>>,
    /// The key the signature verified under.
    pub jwk: Jwk,
}

/// The resolved verification key plus the certificate chain it was resolved
/// from, leaf first. The chain is EMPTY when the key did not come from the
/// `x5c` header (an embedded `jwk`, a pinned key): trust evidence must never
/// parade a header-supplied chain for a key that chain did not vouch for.
#[derive(Clone, Debug)]
pub struct ResolvedKey {
    /// The key the signature must verify under.
    pub jwk: Jwk,
    /// The DER chain the key was resolved from, leaf first; empty for keys
    /// resolved from a JOSE `jwk` member or pinned by the deployment.
    pub x5c_der: Vec<Vec<u8>>,
}

/// Resolves the issuer verification key. Implementations must not treat a
/// resolved key as *trusted*; trust is evaluated separately — and the trust
/// query's evidence is the resolver's own [`ResolvedKey::x5c_der`], never the
/// raw header, so a token cannot attach a decoy chain alongside a key that
/// chain does not vouch for.
pub trait IssuerKeyResolver {
    fn resolve(&self, header: &JoseHeader, iss: &str) -> Result<ResolvedKey>;
}

/// Uses the leaf certificate of the `x5c` header. Performs NO chain validation.
pub struct X5cLeaf;

impl IssuerKeyResolver for X5cLeaf {
    fn resolve(&self, header: &JoseHeader, _iss: &str) -> Result<ResolvedKey> {
        let chain = x5c_chain(header)?;
        let leaf = chain.first().ok_or_else(|| malformed("no x5c header"))?;
        Ok(ResolvedKey {
            jwk: jwk_from_cert_der(leaf)?,
            x5c_der: chain,
        })
    }
}

/// A fixed key, for tests and for pinned issuers.
pub struct StaticKey(pub Jwk);

impl IssuerKeyResolver for StaticKey {
    fn resolve(&self, _h: &JoseHeader, _iss: &str) -> Result<ResolvedKey> {
        Ok(ResolvedKey {
            jwk: self.0.clone(),
            x5c_der: Vec::new(),
        })
    }
}

/// Issuer keys the host resolved ahead of verification: the JWT-VC
/// (non-HAIP) profile, where an SD-JWT names its signing key by `kid` alone
/// and the issuer publishes the key in its JWKS — discovered through
/// `/.well-known/jwt-vc-issuer`. Sans-IO holds: the fetch is the host's;
/// this resolver only consumes what it preloaded.
///
/// Resolution follows the token's own carrier, never a silent fallback: an
/// `x5c` header (HAIP) resolves through [`X5cLeaf`] exactly as before, and a
/// token carrying neither carrier is refused. A present-but-unusable carrier
/// is an error, so a broken chain cannot be rescued by a preloaded key the
/// deployer may not have meant to honor, and vice versa.
#[derive(Debug, Default)]
pub struct IssuerJwksPreloaded {
    /// `(iss, kid)` -> the issuer's public key, fetched and selected by the host.
    keys: HashMap<(String, String), Jwk>,
}

impl IssuerJwksPreloaded {
    /// Record a key the host resolved for an `(iss, kid)` pair. Public halves
    /// only: a private `d` here would hand presentation-time trust to
    /// whatever produced the JWKS document.
    pub fn insert(&mut self, iss: &str, kid: &str, jwk: Jwk) {
        self.keys.insert((iss.to_owned(), kid.to_owned()), jwk);
    }

    /// How many keys the host preloaded (for tests and diagnostics).
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the host preloaded nothing at all (for tests and diagnostics).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl IssuerKeyResolver for IssuerJwksPreloaded {
    fn resolve(&self, header: &JoseHeader, iss: &str) -> Result<ResolvedKey> {
        if header.x5c.is_some() {
            return X5cLeaf.resolve(header, iss);
        }
        let Some(kid) = header.kid.as_deref() else {
            return Err(malformed(
                "issuer jwt names no key: no x5c header and no kid",
            ));
        };
        let Some(jwk) = self.keys.get(&(iss.to_owned(), kid.to_owned())) else {
            return Err(malformed(format!("issuer jwks has no key for kid {kid:?}")));
        };
        if jwk.d.is_some() || jwk.k.is_some() {
            // The host refuses private material at preload; defense in depth.
            // `k` is the signing secret itself for a symmetric JWK — a
            // public issuer key is never either.
            return Err(malformed("issuer jwks entry carries private key material"));
        }
        Ok(ResolvedKey {
            jwk: jwk.clone(),
            x5c_der: Vec::new(),
        })
    }
}

/// The JWT-VC issuer metadata document at `{iss}/.well-known/jwt-vc-issuer`:
/// `{ "issuer": ..., "jwks_uri": ... }`. Both members are REQUIRED, and both
/// MUST be `https` URLs with a host and no userinfo or fragment, so a token's
/// `iss` can never steer the host into a private network or a credentials
/// leak through the fetched locations.
pub fn parse_jwt_vc_issuer_metadata(value: &Value) -> Result<(String, String)> {
    let issuer = https_url_member(value, "issuer")?;
    let jwks_uri = https_url_member(value, "jwks_uri")?;
    Ok((issuer, jwks_uri))
}

fn https_url_member(value: &Value, name: &str) -> Result<String> {
    let url = value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(format!("issuer metadata has no {name}")))?;
    let parsed = url::Url::parse(url)
        .map_err(|_| malformed(format!("issuer metadata {name} is not a URL")))?;
    if parsed.scheme() != "https" {
        return Err(malformed(format!("issuer metadata {name} is not https")));
    }
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(malformed(format!(
            "issuer metadata {name} is not an allowed URL"
        )));
    }
    Ok(url.to_owned())
}

/// Select the one key a `kid` names from an issuer's JWKS. Exactly one key
/// may carry the `kid`; a `use` member, when present, must be `sig`; an
/// `alg` member, when present, must match the token's; private material is
/// refused — a JWKS is a public document.
pub fn select_jwks_key(jwks: &Value, kid: &str, alg: &str) -> Result<Jwk> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("issuer jwks has no keys array"))?;
    let mut found = None;
    for key in keys {
        let key_kid = key.get("kid").and_then(Value::as_str);
        if key_kid != Some(kid) {
            continue;
        }
        if found.is_some() {
            return Err(malformed(format!(
                "issuer jwks has more than one key for kid {kid:?}"
            )));
        }
        if let Some(use_) = key.get("use").and_then(Value::as_str) {
            if use_ != "sig" {
                return Err(malformed(
                    "issuer jwks key for the kid is not for signatures",
                ));
            }
        }
        if let Some(key_alg) = key.get("alg").and_then(Value::as_str) {
            if key_alg != alg {
                return Err(malformed(format!(
                    "issuer jwks key alg {key_alg:?} does not match the token's {alg:?}"
                )));
            }
        }
        if key.get("d").is_some() || key.get("k").is_some() {
            // `k` is the signing secret itself for a symmetric (oct) JWK:
            // a published secret signs for anyone who read the JWKS.
            return Err(malformed("issuer jwks key carries private key material"));
        }
        if key.get("kty").and_then(Value::as_str) == Some("oct") {
            return Err(malformed("issuer jwks key is symmetric"));
        }
        let jwk: Jwk = serde_json::from_value(key.clone())
            .map_err(|e| malformed(format!("issuer jwks key for the kid is not a JWK: {e}")))?;
        found = Some(jwk);
    }
    found.ok_or_else(|| malformed(format!("issuer jwks has no key for kid {kid:?}")))
}

/// Peek the `(iss, kid, alg)` an SD-JWT's issuer-signed JWT names, without
/// verifying anything: the host preloads exactly the issuer keys a response
/// will need before handing the token to [`verify`]. `Ok(None)` means
/// nothing to preload: a token carrying an `x5c` header resolves through
/// its own chain at verification — even a broken chain must fail THERE,
/// not by fetching a JWKS the token never asked for — and a token with no
/// `kid` has nothing for a JWKS lookup to match. The `iss` and `kid` are
/// unverified hints — [`verify`] re-reads both from verified data, and
/// [`IssuerJwksPreloaded`] misses on a mismatch rather than trusting them.
pub fn issuer_key_hint(presentation: &str) -> Result<Option<(String, String, String)>> {
    if presentation.len() > MAX_INPUT {
        return Err(policy("presentation exceeds policy limit"));
    }
    let (jwt, ..) = split(presentation)?;
    let header = decode_header(jwt)?;
    if header.x5c.is_some() {
        return Ok(None);
    }
    let Some(kid) = header.kid.clone() else {
        return Ok(None);
    };
    let Some(payload) = jwt.split('.').nth(1) else {
        return Err(malformed("JWT has no payload"));
    };
    let payload = payload_object(&b64u_decode(payload)?)?;
    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("missing iss"))?
        .to_owned();
    Ok(Some((iss, kid, header.alg.clone())))
}

pub fn x5c_chain(header: &JoseHeader) -> Result<Vec<Vec<u8>>> {
    header
        .x5c
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            B64.decode(c)
                .map_err(|_| malformed("x5c entry is not standard base64"))
        })
        .collect()
}

pub fn jwk_from_cert_der(der: &[u8]) -> Result<Jwk> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| malformed(format!("bad certificate: {e}")))?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| malformed(format!("bad SPKI: {e}")))?;
    Ok(jose_rs::jwk::jwk_from_spki_der(&spki)?)
}

#[derive(Clone, Debug)]
pub enum HolderBinding<'a> {
    /// A key-binding JWT is required; aud and nonce must match.
    /// `transaction_data` carries the TS12 entries the request served
    /// (their original base64url strings): when non-empty, the KB must
    /// carry transaction_data_hashes matching exactly these.
    Required {
        aud: &'a str,
        nonce: &'a str,
        max_age_secs: i64,
        transaction_data: &'a [String],
        /// The response_mode the request announced (TS12 §3.6): the KB's
        /// `response_mode` claim must echo it exactly.
        expected_response_mode: &'a str,
    },
    /// No key binding expected. A KB-JWT in the input is an error.
    NotRequired,
}

pub struct VerifyParams<'a> {
    /// Unix seconds, supplied by the caller.
    pub now: i64,
    pub leeway_secs: i64,
    /// Allowed `alg` values for issuer and KB-JWT signatures.
    pub allowed_algs: &'a [&'a str],
    /// Accept the legacy `vc+sd-jwt` typ in addition to `dc+sd-jwt`.
    pub allow_legacy_typ: bool,
    pub holder_binding: HolderBinding<'a>,
}

/// The clock-skew leeway (seconds) applied to freshness checks by
/// [`VerifyParams::new`] — both the permitted future `iat` and the far edge of
/// the KB-JWT freshness window.
pub const DEFAULT_FRESHNESS_LEEWAY_SECS: i64 = 60;

/// How long a replay marker for an accepted KB-JWT must be retained, given the
/// binding's `max_age_secs`, so the marker never expires while the identical
/// push could still verify. A KB accepted now may carry an `iat` up to
/// `leeway` in the future, and the freshness check (`sdjwt::verify`) accepts it
/// while `iat >= now - max_age - leeway`; the last instant it verifies is thus
/// `iat + max_age + leeway = now + max_age + 2*leeway`. The `+1` clears the
/// inclusive boundary. Retaining less than this reopens the push to replay.
pub fn replay_retention_secs(max_age_secs: i64) -> i64 {
    max_age_secs + 2 * DEFAULT_FRESHNESS_LEEWAY_SECS + 1
}

impl<'a> VerifyParams<'a> {
    pub fn new(now: i64, holder_binding: HolderBinding<'a>) -> Self {
        Self {
            now,
            leeway_secs: DEFAULT_FRESHNESS_LEEWAY_SECS,
            allowed_algs: &["ES256", "ES384"],
            allow_legacy_typ: false,
            holder_binding,
        }
    }
}

#[derive(Clone, Debug)]
pub struct StatusRef {
    pub idx: u64,
    pub uri: String,
}

/// A presentation whose signatures and disclosures verified. Issuer trust has
/// NOT been evaluated: callers must pass `issuer` to the trust layer.
#[derive(Debug)]
pub struct CryptoVerified {
    pub claims: Map<String, Value>,
    pub vct: String,
    pub issuer: IssuerEvidence,
    pub holder_key: Option<Jwk>,
    pub status: Option<StatusRef>,
    pub exp: Option<i64>,
    /// The KB-JWT's transaction-binding evidence (TS12 §3.6), present
    /// when the presentation bound transaction data: the verified jti,
    /// response_mode, and amr — the PSD2 traceability evidence the
    /// relying party must see (V4).
    pub transaction_binding: Option<TransactionBinding>,
}

/// The verified TS12 §3.6 KB evidence — what the wallet's KB asserted
/// about the transaction it showed the user.
#[derive(Debug, Clone, PartialEq)]
pub struct TransactionBinding {
    /// The KB's own jti (§3.6 REQUIRED): the transaction
    /// confirmation's identifier, fresh per presentation.
    pub jti: String,
    /// The response_mode the KB claims (§3.6 REQUIRED): matches the
    /// request's mode.
    pub response_mode: String,
    /// The amr the KB claims (§3.6 REQUIRED): the wallet's
    /// authentication methods — PSD2's "how the user confirmed".
    pub amr: Vec<String>,
}

struct Disclosure {
    name: Option<String>,
    value: Value,
}

struct Walker {
    by_digest: HashMap<String, Disclosure>,
    seen: HashSet<String>,
    used: HashSet<String>,
    hash: HashAlg,
}

fn number_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>> {
    match claims.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_f64().map(|f| f as i64))
            .map(Some)
            .ok_or_else(|| malformed(format!("{name} must be a number"))),
    }
}

fn parse_disclosure(raw: &str, hash: HashAlg) -> Result<(String, Disclosure)> {
    let bytes = b64u_decode(raw)?;
    let v = crate::json_strict::from_slice(&bytes)
        .map_err(|e| malformed(format!("disclosure is not JSON: {e}")))?;
    let arr = v
        .as_array()
        .ok_or_else(|| malformed("disclosure is not an array"))?;
    if !matches!(arr.first(), Some(Value::String(_))) {
        return Err(malformed("disclosure salt must be a string"));
    }
    let d = match arr.len() {
        3 => {
            let name = arr[1]
                .as_str()
                .ok_or_else(|| malformed("disclosure claim name must be a string"))?;
            if name == "_sd" || name == "..." {
                return Err(policy(format!("disclosure of reserved name {name}")));
            }
            Disclosure {
                name: Some(name.to_owned()),
                value: arr[2].clone(),
            }
        }
        2 => Disclosure {
            name: None,
            value: arr[1].clone(),
        },
        n => return Err(malformed(format!("disclosure has {n} elements"))),
    };
    // The digest is over the exact received string, not a re-serialization.
    Ok((hash.digest_b64u(raw.as_bytes()), d))
}

impl Walker {
    fn note_digest(&mut self, d: &str) -> Result<()> {
        if !self.seen.insert(d.to_owned()) {
            return Err(policy("digest appears more than once"));
        }
        Ok(())
    }

    fn value(&mut self, v: Value, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(policy("claims nested too deeply"));
        }
        match v {
            Value::Object(m) => Ok(Value::Object(self.object(m, depth, false)?)),
            Value::Array(a) => Ok(Value::Array(self.array(a, depth)?)),
            other => Ok(other),
        }
    }

    fn array(&mut self, a: Vec<Value>, depth: usize) -> Result<Vec<Value>> {
        let mut out = Vec::with_capacity(a.len());
        for el in a {
            if let Value::Object(m) = &el {
                if let Some(d) = m.get("...") {
                    if m.len() != 1 {
                        return Err(malformed("array digest object has extra members"));
                    }
                    let digest = d
                        .as_str()
                        .ok_or_else(|| malformed("array digest must be a string"))?
                        .to_owned();
                    self.note_digest(&digest)?;
                    if let Some(disc) = self.by_digest.remove(&digest) {
                        self.used.insert(digest.clone());
                        if disc.name.is_some() {
                            return Err(malformed("property disclosure used for an array element"));
                        }
                        out.push(self.value(disc.value, depth + 1)?);
                    }
                    // No matching disclosure: the element stays concealed and is dropped.
                    continue;
                }
            }
            out.push(self.value(el, depth + 1)?);
        }
        Ok(out)
    }

    fn object(
        &mut self,
        mut m: Map<String, Value>,
        depth: usize,
        top: bool,
    ) -> Result<Map<String, Value>> {
        let sd = m.remove("_sd");
        let mut out = Map::new();
        for (k, v) in std::mem::take(&mut m) {
            out.insert(k, self.value(v, depth + 1)?);
        }
        if let Some(sd) = sd {
            let list = sd
                .as_array()
                .ok_or_else(|| malformed("_sd must be an array"))?;
            for d in list {
                let digest = d
                    .as_str()
                    .ok_or_else(|| malformed("_sd entries must be strings"))?
                    .to_owned();
                self.note_digest(&digest)?;
                if let Some(disc) = self.by_digest.remove(&digest) {
                    self.used.insert(digest);
                    let name = disc
                        .name
                        .ok_or_else(|| malformed("array disclosure used for a property"))?;
                    if top && NOT_DISCLOSABLE.contains(&name.as_str()) {
                        return Err(policy(format!(
                            "claim {name} must not be selectively disclosable"
                        )));
                    }
                    if out.contains_key(&name) {
                        return Err(policy(format!(
                            "disclosed claim {name} collides with an existing claim"
                        )));
                    }
                    let v = self.value(disc.value, depth + 1)?;
                    out.insert(name, v);
                }
            }
        }
        Ok(out)
    }
}

/// Split `jwt~d1~d2~[kb]` into (jwt, disclosures, kb, signed-prefix-for-sd_hash).
fn split(presentation: &str) -> Result<(&str, Vec<&str>, Option<&str>, &str)> {
    if presentation.len() > MAX_INPUT {
        return Err(policy("presentation too large"));
    }
    let parts: Vec<&str> = presentation.split('~').collect();
    if parts.len() < 2 {
        return Err(malformed("not an SD-JWT presentation (no ~ separator)"));
    }
    let last = parts[parts.len() - 1];
    let disclosures = parts[1..parts.len() - 1].to_vec();
    if disclosures.iter().any(|d| d.is_empty()) {
        return Err(malformed("empty disclosure"));
    }
    let prefix_len = presentation.len() - last.len();
    Ok((
        parts[0],
        disclosures,
        if last.is_empty() { None } else { Some(last) },
        &presentation[..prefix_len],
    ))
}

fn check_alg(alg: &str, allowed: &[&str]) -> Result<()> {
    if alg.eq_ignore_ascii_case("none") || !allowed.contains(&alg) {
        return Err(policy(format!("alg {alg} is not allowed")));
    }
    Ok(())
}

fn payload_object(bytes: &[u8]) -> Result<Map<String, Value>> {
    let value = crate::json_strict::from_slice(bytes)
        .map_err(|e| malformed(format!("JWT payload: {e}")))?;
    match value {
        Value::Object(m) => Ok(m),
        _ => Err(malformed("JWT payload is not a JSON object")),
    }
}

fn decode_header(jwt: &str) -> Result<JoseHeader> {
    let encoded = jwt
        .split('.')
        .next()
        .ok_or_else(|| malformed("JWT has no header"))?;
    crate::json_strict::from_slice(&b64u_decode(encoded)?)?;
    Ok(jws::decode_header(jwt)?)
}

/// Verify an SD-JWT VC presentation.
fn valid_scheme(scheme: &str) -> bool {
    let Some(first) = scheme.chars().next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn valid_userinfo(userinfo: &str) -> bool {
    userinfo.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
            )
    })
}

fn valid_reg_name(host: &str) -> bool {
    !host.is_empty()
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b'%'
                )
        })
}

fn valid_ipv_future(literal: &str) -> bool {
    let Some((version, address)) = literal.split_once('.') else {
        return false;
    };
    let Some(version) = version
        .strip_prefix('v')
        .or_else(|| version.strip_prefix('V'))
    else {
        return false;
    };
    !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !address.is_empty()
        && address.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b':'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                )
        })
}

fn valid_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.matches('@').count() > 1 {
        return false;
    }
    let (userinfo, host_port) = authority
        .rsplit_once('@')
        .map_or(("", authority), |(userinfo, host)| (userinfo, host));
    if !valid_userinfo(userinfo) {
        return false;
    }
    if let Some(literal) = host_port.strip_prefix('[') {
        let Some((literal, suffix)) = literal.split_once(']') else {
            return false;
        };
        if literal.parse::<std::net::Ipv6Addr>().is_err() && !valid_ipv_future(literal) {
            return false;
        }
        return suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(|port| port.bytes().all(|byte| byte.is_ascii_digit()));
    }
    if host_port.matches(':').count() > 1 {
        return false;
    }
    let (host, port) = host_port
        .rsplit_once(':')
        .map_or((host_port, ""), |(host, port)| (host, port));
    valid_reg_name(host) && port.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn valid_status_uri(uri: &str) -> bool {
    // Token Status List §6.2 uses an RFC 3986 URI, not an IRI or a WHATWG
    // normalized URL. The byte scan rejects raw whitespace/non-ASCII and
    // malformed percent escapes; the structure pass then validates each
    // URI component.
    valid_uri_bytes(uri) && valid_uri_structure(uri)
}

/// The WRPRC carrier's status-reference validation (crate::wrprc): the
/// same §6.2 RFC 3986 check the credential status references use — the
/// WRPRC's `status.status_list.uri` is the same class of reference.
pub(crate) fn status_uri_is_valid(uri: &str) -> bool {
    valid_status_uri(uri)
}

// The first pass: every byte is ASCII and either an allowed URI character
// or the lead of a well-formed percent escape.
fn valid_uri_bytes(uri: &str) -> bool {
    if uri.is_empty() || !uri.is_ascii() {
        return false;
    }
    let bytes = uri.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        let allowed = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'/'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            );
        if !allowed {
            return false;
        }
        index += 1;
    }
    true
}

// The second pass: scheme, optional authority, path, query and fragment
// must satisfy RFC 3986's component rules.
fn valid_uri_structure(uri: &str) -> bool {
    let Some((scheme, remainder)) = uri.split_once(':') else {
        return false;
    };
    if !valid_scheme(scheme) {
        return false;
    }
    let parts: Vec<&str> = remainder.split('#').collect();
    if parts.len() > 2 {
        return false;
    }
    let (hierarchical, query) = parts[0]
        .split_once('?')
        .map_or((parts[0], None), |(hierarchical, query)| {
            (hierarchical, Some(query))
        });
    let is_http = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
    let (authority, path) = if let Some(after_slashes) = hierarchical.strip_prefix("//") {
        let end = after_slashes
            .find('/')
            .map_or(hierarchical.len(), |index| index + 2);
        let authority = &hierarchical[2..end];
        if (is_http || !authority.is_empty()) && !valid_authority(authority) {
            return false;
        }
        (authority, &hierarchical[end..])
    } else {
        if is_http {
            return false;
        }
        // RFC 3986 path-absolute uses segment-nz-nc for its first segment:
        // without an authority, a colon is allowed only in later segments.
        if hierarchical.starts_with('/')
            && hierarchical[1..]
                .split('/')
                .next()
                .is_some_and(|segment| segment.contains(':'))
        {
            return false;
        }
        ("", hierarchical)
    };
    if is_http && authority.is_empty() {
        return false;
    }
    if path.contains('[') || path.contains(']') {
        return false;
    }
    if query.is_some_and(|query| query.contains('[') || query.contains(']')) {
        return false;
    }
    if parts
        .get(1)
        .is_some_and(|fragment| fragment.contains('[') || fragment.contains(']'))
    {
        return false;
    }
    true
}

pub fn verify(
    presentation: &str,
    resolver: &dyn IssuerKeyResolver,
    p: &VerifyParams,
) -> Result<CryptoVerified> {
    let (jwt, raw_disclosures, kb, sd_hash_input) = split(presentation)?;
    if raw_disclosures.len() > MAX_DISCLOSURES {
        return Err(policy("too many disclosures"));
    }

    // 1. Issuer-signed JWT: header checks, key resolution, signature.
    let header = decode_header(jwt)?;
    check_alg(&header.alg, p.allowed_algs)?;
    match header.typ.as_deref() {
        Some("dc+sd-jwt") => {}
        Some("vc+sd-jwt") if p.allow_legacy_typ => {}
        other => return Err(policy(format!("unexpected typ {other:?}"))),
    }
    // The unverified `iss` only selects which key to try; it is re-checked below.
    let unverified = jwt
        .split('.')
        .nth(1)
        .ok_or_else(|| malformed("JWT has no payload"))?;
    let unverified = payload_object(&b64u_decode(unverified)?)?;
    let iss_hint = unverified
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("missing iss"))?;
    let resolved = resolver.resolve(&header, iss_hint)?;
    let payload = jws::compact::verify_with_jwk(&resolved.jwk, jwt)
        .map_err(|e| integrity(format!("issuer signature: {e}")))?;
    let mut claims = payload_object(&payload)?;
    // Same bytes as the unverified parse above, so `iss` equals `iss_hint`; read it
    // from the verified payload anyway so only verified data feeds the result.
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("missing iss"))?
        .to_owned();

    // 2. Registered claims.
    let vct = claims
        .get("vct")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("missing vct"))?
        .to_owned();
    let exp = number_claim(&claims, "exp")?;
    if let Some(exp) = exp {
        if p.now >= exp + p.leeway_secs {
            return Err(policy("credential expired"));
        }
    }
    if let Some(nbf) = number_claim(&claims, "nbf")? {
        if p.now + p.leeway_secs < nbf {
            return Err(policy("credential not yet valid"));
        }
    }
    if let Some(iat) = number_claim(&claims, "iat")? {
        if iat > p.now + p.leeway_secs {
            return Err(policy("credential issued in the future"));
        }
    }

    // 3. Disclosures.
    let hash = match claims.remove("_sd_alg") {
        None => HashAlg::Sha256,
        Some(Value::String(s)) => HashAlg::from_name(&s)?,
        Some(_) => return Err(malformed("_sd_alg must be a string")),
    };
    let mut by_digest = HashMap::new();
    for raw in &raw_disclosures {
        let (digest, d) = parse_disclosure(raw, hash)?;
        if by_digest.insert(digest, d).is_some() {
            return Err(policy("duplicate disclosure"));
        }
    }
    let count = by_digest.len();
    let mut w = Walker {
        by_digest,
        seen: HashSet::new(),
        used: HashSet::new(),
        hash,
    };
    let claims = w.object(claims, 0, true)?;
    if w.used.len() != count {
        return Err(policy(
            "a disclosure is not referenced by the signed payload",
        ));
    }
    let _ = w.hash;

    // 4. Holder binding.
    let cnf_jwk = match claims.get("cnf") {
        None => None,
        Some(c) => {
            let jwk = c.get("jwk").ok_or_else(|| malformed("cnf without jwk"))?;
            let jwk: Jwk = serde_json::from_value(jwk.clone())
                .map_err(|e| malformed(format!("bad cnf.jwk: {e}")))?;
            if jwk.d.is_some() || jwk.k.is_some() {
                return Err(policy("cnf.jwk contains private key material"));
            }
            Some(jwk)
        }
    };
    // The TS12 §3.6 evidence the KB check captures (V1+V4): the jti,
    // response_mode, and amr the wallet asserted — None when no
    // transaction data was bound.
    let mut transaction_binding: Option<TransactionBinding> = None;
    match (&p.holder_binding, kb) {
        (HolderBinding::NotRequired, None) => {}
        (HolderBinding::NotRequired, Some(_)) => return Err(policy("unexpected key-binding JWT")),
        (HolderBinding::Required { .. }, None) => return Err(policy("key-binding JWT required")),
        (
            HolderBinding::Required {
                aud,
                nonce,
                max_age_secs,
                transaction_data,
                expected_response_mode,
            },
            Some(kb),
        ) => {
            let holder = cnf_jwk
                .as_ref()
                .ok_or_else(|| policy("key binding presented but credential has no cnf"))?;
            let kb_header = decode_header(kb)?;
            check_alg(&kb_header.alg, p.allowed_algs)?;
            if kb_header.typ.as_deref() != Some("kb+jwt") {
                return Err(policy("key-binding JWT typ must be kb+jwt"));
            }
            let kb_payload = jws::compact::verify_with_jwk(holder, kb)
                .map_err(|e| integrity(format!("KB-JWT signature: {e}")))?;
            let kbc = payload_object(&kb_payload)?;
            if kbc.get("aud").and_then(Value::as_str) != Some(*aud) {
                return Err(policy("KB-JWT aud mismatch"));
            }
            if kbc.get("nonce").and_then(Value::as_str) != Some(*nonce) {
                return Err(policy("KB-JWT nonce mismatch"));
            }
            let iat = number_claim(&kbc, "iat")?.ok_or_else(|| malformed("KB-JWT without iat"))?;
            if iat > p.now + p.leeway_secs || iat < p.now - max_age_secs - p.leeway_secs {
                return Err(policy("KB-JWT iat outside the accepted window"));
            }
            let expected = hash.digest_b64u(sd_hash_input.as_bytes());
            if kbc.get("sd_hash").and_then(Value::as_str) != Some(expected.as_str()) {
                return Err(integrity("KB-JWT sd_hash does not match the presentation"));
            }
            // TS12: the transaction-data binding. When the request served
            // transaction data, the KB MUST carry transaction_data_hashes
            // matching exactly the served entries' digests — the wallet
            // cannot skip the transaction (a wallet that ignored the
            // entries signs without them; the user never saw the
            // transaction). When NO transaction data was served, a KB
            // carrying transaction_data_hashes is refused: the wallet
            // binding entries the verifier never sent is a mismatch the
            // verifier must not silently accept.
            if !transaction_data.is_empty() {
                let Some(hashes) = kbc.get("transaction_data_hashes").and_then(Value::as_array)
                else {
                    return Err(policy(
                        "the KB-JWT carries no transaction_data_hashes — the wallet did not bind the served transaction data",
                    ));
                };
                // The transaction hashes bind the SERVED entries with the
                // REQUEST's transaction hash algorithm (OpenID4VP
                // B.3.3.1: sha-256 is the interop algorithm) — never the
                // credential's _sd_alg, which governs the DISCLOSURE
                // digests (and may be sha-384). A wallet's SHA-256
                // transaction hashes must match on a sha-384 credential
                // too; a hash falsely declared sha-256 must still fail
                // against SHA-256, not the disclosure's hash (#139).
                let expected_hashes: Vec<String> = transaction_data
                    .iter()
                    .map(|entry| {
                        use base64::Engine;
                        use sha2::{Digest, Sha256};
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(Sha256::digest(entry.as_bytes()))
                    })
                    .collect();
                // #149: every presented hash must be a string — a
                // null, object or number is not evidence of a binding,
                // it is a malformed claim, and dropping it silently
                // would accept a shape the spec does not define.
                if hashes.iter().any(|v| !v.is_string()) {
                    return Err(policy(
                        "the KB-JWT's transaction_data_hashes must be an array of strings (TS12 §3.6)",
                    ));
                }
                let presented_hashes: Vec<String> = hashes
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                // The KB must bind ALL the served entries — a subset
                // leaves a transaction the wallet did not show the user.
                let mut expected_sorted = expected_hashes.clone();
                expected_sorted.sort();
                let mut presented_sorted = presented_hashes.clone();
                presented_sorted.sort();
                if expected_sorted != presented_sorted {
                    return Err(integrity(
                        "the KB-JWT's transaction_data_hashes do not match the served transaction data — every served entry must be bound",
                    ));
                }
            } else if kbc.get("transaction_data_hashes").is_some() {
                return Err(policy(
                    "the KB-JWT carries transaction_data_hashes but the request served no transaction data",
                ));
            }
            // The TS12 §3.6 REQUIRED KB claims when transaction data is
            // bound: jti (the KB's own id), response_mode, amr. A KB
            // missing them is not the TS12 shape — a non-TS12 KB passing
            // the transaction check would bind the transaction while
            // claiming a pre-TS12 shape. Each claim's own check refuses
            // the missing member (a missing claim fails the string/shape
            // check that follows), so there is no separate presence loop.
            if !transaction_data.is_empty() {
                // V1 (the ITP alignment): jti fresh and random — a string;
                // response_mode a string; amr at least two categories (the
                // wallet's possession+knowledge/inherence split PSD2 asks).
                let jti_value = kbc.get("jti").cloned().unwrap_or(Value::Null);
                // #144: the Authentication Code must be a non-empty,
                // sized string — an empty or trivially short jti is
                // not evidence of a fresh, random identifier (TS12
                // §3.6), and a replayed one is a separate policy
                // concern (the session's replay window).
                let jti_str = jti_value.as_str().unwrap_or("");
                if jti_str.len() < 16 {
                    return Err(policy(
                        "the KB-JWT's jti must be a non-empty, sized identifier (TS12 §3.6)",
                    ));
                }
                if !kbc
                    .get("response_mode")
                    .map(|v| v.is_string())
                    .unwrap_or(false)
                {
                    return Err(policy(
                        "the KB-JWT's response_mode must be a string (TS12 §3.6)",
                    ));
                }
                // §3.6: the KB's response_mode must ECHO the request's —
                // a wallet claiming a different mode saw a different
                // session than the one being answered.
                let response_mode = kbc.get("response_mode").and_then(Value::as_str);
                if response_mode != Some(expected_response_mode) {
                    return Err(policy(
                        "the KB-JWT's response_mode must match the request's (TS12 §3.6)",
                    ));
                }
                // OpenID4VP B.3.3.1: the request named sha-256, so the
                // KB's transaction_data_hashes_alg is REQUIRED and MUST be
                // one of the request's values.
                let alg = kbc.get("transaction_data_hashes_alg");
                let alg_ok = match alg {
                    Some(Value::String(s)) => s == "sha-256",
                    Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some("sha-256")),
                    _ => false,
                };
                if !alg_ok {
                    return Err(policy(
                        "the KB-JWT's transaction_data_hashes_alg must name sha-256 — the algorithm the request offered (OpenID4VP B.3.3.1)",
                    ));
                }
                let amr_value = kbc.get("amr").cloned().unwrap_or(Value::Null);
                // The amr is the ARF shape: an array of single-key
                // objects naming the authentication category —
                // possession, knowledge or inherence. The factors must
                // span at least two DISTINCT categories: two
                // knowledge factors are one factor (the PSD2
                // two-element authentication requirement).
                let amr_list: Vec<String> = match &amr_value {
                    Value::Array(arr) => {
                        let mut categories = Vec::with_capacity(arr.len());
                        for factor in arr {
                            let Some(map) = factor.as_object() else {
                                return Err(policy(
                                    "the KB-JWT's amr entries must be single-category objects (TS12 §3.6)",
                                ));
                            };
                            if map.len() != 1 {
                                return Err(policy(
                                    "each amr entry must name exactly one authentication category (TS12 §3.6)",
                                ));
                            }
                            let category = map.keys().next().cloned().unwrap_or_default();
                            if !matches!(
                                category.as_str(),
                                "possession" | "knowledge" | "inherence"
                            ) {
                                return Err(policy(format!(
                                    "unknown amr category {category:?} (TS12 §3.6: possession, knowledge or inherence)"
                                )));
                            }
                            // #144: the METHOD value must be a non-empty
                            // string — a null or non-string value is not
                            // evidence of an applied factor (TS12 §3.6),
                            // and an unknown method name is not a claim
                            // this verifier can record as two-factor
                            // PSD2 evidence.
                            let method = map.values().next().and_then(Value::as_str).unwrap_or("");
                            if method.is_empty() {
                                return Err(policy(
                                    "each amr entry's method must be a non-empty string (TS12 §3.6)",
                                ));
                            }
                            categories.push(category);
                        }
                        categories
                    }
                    _ => {
                        return Err(policy("the KB-JWT's amr must be an array (TS12 §3.6)"));
                    }
                };
                let distinct = amr_list
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len();
                if amr_list.is_empty() || distinct < 2 {
                    return Err(policy(
                        "the KB-JWT's amr must span at least two authentication categories (TS12 §3.6, the PSD2 two-factor requirement)",
                    ));
                }
                // Capture the verified evidence (V4): the RP's PSD2 traceability.
                transaction_binding = Some(TransactionBinding {
                    jti: jti_value.as_str().unwrap_or_default().to_owned(),
                    response_mode: kbc
                        .get("response_mode")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    amr: amr_list,
                });
            }
        }
    }

    // 5. Evidence and status. A malformed status_list reference is not the
    // same as no reference: accepting it would silently skip status checking.
    let status = match claims.get("status") {
        None => None,
        Some(status) => {
            let status = status
                .as_object()
                .ok_or_else(|| malformed("status must be an object"))?;
            if status.is_empty() {
                return Err(malformed("status must not be empty"));
            }
            match status.get("status_list") {
                None => None,
                Some(status_list) => {
                    let status_list = status_list
                        .as_object()
                        .ok_or_else(|| malformed("status.status_list must be an object"))?;
                    let idx = status_list
                        .get("idx")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            malformed("status.status_list.idx must be an unsigned integer")
                        })?;
                    let uri = status_list
                        .get("uri")
                        .and_then(Value::as_str)
                        .ok_or_else(|| malformed("status.status_list.uri must be a string"))?;
                    // Token Status List §6.2 requires an RFC 3986 URI. The
                    // transport applies its separate HTTPS and egress policy.
                    if !valid_status_uri(uri) {
                        return Err(malformed("status.status_list.uri must be a valid URI"));
                    }
                    Some(StatusRef {
                        idx,
                        uri: uri.to_owned(),
                    })
                }
            }
        }
    };
    let exp_out = exp;
    Ok(CryptoVerified {
        vct,
        issuer: IssuerEvidence {
            iss,
            alg: header.alg.clone(),
            kid: header.kid.clone(),
            x5c_der: resolved.x5c_der,
            jwk: resolved.jwk,
        },
        holder_key: cnf_jwk,
        status,
        exp: exp_out,
        transaction_binding,
        claims,
    })
}
