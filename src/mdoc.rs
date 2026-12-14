//! ISO/IEC 18013-5 DeviceResponse verification (reader side), sans-IO.
//!
//! Establishes that a response is authentic: the issuer's COSE_Sign1 over the MSO
//! verifies under the leaf of its `x5chain`, every released element hashes to an MSO
//! digest, and DeviceAuth (signature or MAC) binds the response to this session's
//! transcript and the device key in the MSO. It does **not** evaluate trust in the
//! issuer; the chain is returned as [`MdocVerified::issuer`] for the AuthZEN layer.

use std::collections::{BTreeMap, HashSet};

use ciborium::Value;
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::{PublicKey, SecretKey};
use p384::ecdsa::{Signature as Signature384, VerifyingKey as VerifyingKey384};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::der::{Decode, Encode};

use crate::{Error, Result};

/// An EC public key on either curve the verifier accepts — P-256 or
/// P-384. The hand-rolled COSE paths (mdoc, status lists) key off the
/// curve: ES256 (-7) is P-256, ES384 (-35) is P-384, and the alg must
/// agree with the curve.
#[derive(Debug, Clone)]
pub enum EcKey {
    P256(VerifyingKey),
    P384(VerifyingKey384),
    /// An OKP public key (issue #126, wallet-core #270's generic key
    /// handling): COSE kty 1, the curve's number in `-1` and the raw
    /// public key bytes at `-2` (RFC 9053 §7) — Ed448 is curve 7. The
    /// ECDSA verification paths take P-256/P-384 only; the OKP key
    /// PARSES (so a wrong-alg presentation refuses at the alg gate
    /// with the truth named, not at the key parse), and every verify
    /// path on it fails closed until an Ed448 verify exists.
    Okp {
        /// The declared COSE alg (label 3, e.g. -483 for Ed448): carried
        /// for the downstream consumer to map and validate against the
        /// curve (issue #131) — never derived from the key's bytes.
        alg: Option<i64>,
        crv: i64,
        key: Vec<u8>,
    },
    /// An AKP public key (RFC 9964): COSE kty 7 with the raw public
    /// key bytes at `-1` — ML-DSA's form. Same posture as OKP: parsed,
    /// never silently verified.
    Akp {
        /// The declared COSE alg (label 3 — ML-DSA-44 -77, -65 -78,
        /// -87 -79): carried verbatim for the downstream consumer to
        /// map and validate against the key's size (issue #131) — the
        /// algorithm is recorded on the key, never inferred from the
        /// byte length.
        alg: Option<i64>,
        key: Vec<u8>,
    },
}

impl EcKey {
    /// Build from the uncompressed SEC1 point bytes — the length decides
    /// the curve: 65 bytes (0x04 + 32 + 32) is P-256, 97 bytes
    /// (0x04 + 48 + 48) is P-384.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            65 => Ok(Self::P256(
                VerifyingKey::from_sec1_bytes(bytes).map_err(|_| malformed("key_off_curve"))?,
            )),
            97 => Ok(Self::P384(
                VerifyingKey384::from_sec1_bytes(bytes).map_err(|_| malformed("key_off_curve"))?,
            )),
            _ => Err(malformed("ec_key_sec1_len")),
        }
    }

    /// The COSE alg this key signs with: -7 (ES256) on P-256, -35
    /// (ES384) on P-384. An OKP or AKP key signs with no ECDSA pair —
    /// the callers that reach this for one have already refused at the
    /// alg gate; here the unreachable arm names the invariant.
    fn cose_alg(&self) -> i64 {
        match self {
            Self::P256(_) => -7,
            Self::P384(_) => -35,
            Self::Okp { .. } | Self::Akp { .. } => 0,
        }
    }

    /// Verify a raw r||s signature over `tbs` under this key.
    pub(crate) fn verify(&self, tbs: &[u8], sig: &[u8]) -> Result<()> {
        match self {
            Self::P256(key) => {
                let sig = Signature::from_slice(sig).map_err(|_| malformed("signature_length"))?;
                key.verify(tbs, &sig)
                    .map_err(|_| Error::Integrity("cose_signature".into()))
            }
            Self::P384(key) => {
                let sig =
                    Signature384::from_slice(sig).map_err(|_| malformed("signature_length"))?;
                key.verify(tbs, &sig)
                    .map_err(|_| Error::Integrity("cose_signature".into()))
            }
            // No ECDSA verification exists for OKP (Ed448) or AKP
            // (ML-DSA) keys — the alg gates refuse their presentations
            // before a key reaches a verify; reaching here means a
            // gate failed open and the verify is the last wall.
            Self::Okp { .. } | Self::Akp { .. } => Err(policy("device_key_alg_unsupported")),
        }
    }

    /// The P-256 view, when the key is on P-256 — the deviceMac path
    /// (ECDH over P-256) is the one construction that stays curve-locked.
    pub(crate) fn try_p256(&self) -> Result<PublicKey> {
        match self {
            Self::P256(key) => Ok(PublicKey::from_sec1_bytes(&key.to_sec1_bytes())
                .map_err(|_| malformed("key_off_curve"))?),
            Self::P384(_) | Self::Okp { .. } | Self::Akp { .. } => {
                Err(policy("device_mac_requires_p256"))
            }
        }
    }
}

/// Verify a COSE ECDSA signature: the declared alg must agree with the
/// key's curve (ES256/-7 ↔ P-256, ES384/-35 ↔ P-384), then the raw
/// r||s signature verifies over `tbs`.
pub(crate) fn verify_cose_ecdsa(
    key: &EcKey,
    tbs: &[u8],
    sig: &[u8],
    alg: Option<i64>,
) -> Result<()> {
    let want = key.cose_alg();
    if alg != Some(want) {
        return Err(policy("cose_alg_curve_mismatch"));
    }
    key.verify(tbs, sig)
}

const MAX_DOCS: usize = 8;
const MAX_ITEMS: usize = 1000;
const MIN_RANDOM: usize = 16;

fn malformed(s: &str) -> Error {
    Error::Malformed(s.into())
}
fn policy(s: &str) -> Error {
    Error::Policy(s.into())
}

/// Where the issuer's key came from. Not trust.
#[derive(Clone, Debug)]
pub struct MdocIssuer {
    /// DER certificates from `x5chain`, leaf first.
    pub x5c_der: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validity {
    pub signed: i64,
    pub valid_from: i64,
    pub valid_until: i64,
}

#[derive(Debug)]
pub struct MdocVerified {
    pub doc_type: String,
    /// The MSO's Token Status List reference (ETSI TS 119 472-2: the
    /// `status.status_list` member — `{uri, idx}`), carried for the
    /// caller's revocation check. `None` when the MSO carries no status:
    /// a PID without a status reference is a trust-policy decision the
    /// CALLER makes (the German guidelines' V-19/V-20), not one this
    /// parse makes.
    pub status: Option<crate::sdjwt::StatusRef>,
    /// namespace -> element identifier -> value, only elements that were released and digest-checked.
    pub elements: BTreeMap<String, BTreeMap<String, Value>>,
    pub issuer: MdocIssuer,
    pub validity: Validity,
    pub device_key: EcKey,
}

pub enum DeviceKeyAuth<'a> {
    /// Needed to verify `deviceMac`: the reader's ephemeral private key for this session.
    Mac { ereader: &'a SecretKey },
    /// Only `deviceSignature` is acceptable.
    SignatureOnly,
}

pub struct Params<'a> {
    /// Tag-24 wrapped SessionTranscript, exactly as used for session key derivation.
    pub session_transcript_bytes: &'a [u8],
    pub now: i64,
    pub device_auth: DeviceKeyAuth<'a>,
    /// If set, only these document types are accepted.
    pub expected_doc_types: Option<&'a [&'a str]>,
}

// ---- CBOR helpers --------------------------------------------------------------------------

pub(crate) fn enc(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("in-memory cbor write");
    out
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Value> {
    // from_reader leaves trailing bytes unread; require exact consumption.
    let mut cur = bytes;
    let v: Value = ciborium::from_reader(&mut cur).map_err(|_| malformed("cbor"))?;
    if !cur.is_empty() {
        return Err(malformed("cbor_trailing_bytes"));
    }
    Ok(v)
}

fn text_map(v: &Value) -> Result<BTreeMap<String, &Value>> {
    let Value::Map(m) = v else {
        return Err(malformed("expected_map"));
    };
    let mut out = BTreeMap::new();
    for (k, val) in m {
        let Value::Text(k) = k else {
            return Err(malformed("map_key_not_text"));
        };
        if out.insert(k.clone(), val).is_some() {
            return Err(malformed("duplicate_map_key"));
        }
    }
    Ok(out)
}

/// Reject members this verifier does not understand: a renamed or extra member must not be ignored.
fn only(m: &BTreeMap<String, &Value>, allowed: &[&str]) -> Result<()> {
    match m.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(Error::Malformed(format!("unknown_member_{k}"))),
        None => Ok(()),
    }
}
fn empty_map(v: &Value) -> Result<()> {
    match v {
        Value::Map(m) if m.is_empty() => Ok(()),
        _ => Err(malformed("expected_empty_map")),
    }
}

fn as_text(v: &Value) -> Result<&str> {
    if let Value::Text(s) = v {
        Ok(s)
    } else {
        Err(malformed("expected_text"))
    }
}
fn as_bytes(v: &Value) -> Result<&[u8]> {
    if let Value::Bytes(b) = v {
        Ok(b)
    } else {
        Err(malformed("expected_bytes"))
    }
}
fn as_array(v: &Value) -> Result<&[Value]> {
    if let Value::Array(a) = v {
        Ok(a)
    } else {
        Err(malformed("expected_array"))
    }
}
fn get<'a>(m: &BTreeMap<String, &'a Value>, k: &str) -> Result<&'a Value> {
    m.get(k)
        .copied()
        .ok_or_else(|| Error::Malformed(format!("missing_{k}")))
}
pub(crate) fn tag24(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Tag(24, inner) => as_bytes(inner),
        _ => Err(malformed("expected_tag24")),
    }
}

/// `tdate` -> unix seconds. Only `YYYY-MM-DDThh:mm:ssZ` (UTC, no fraction) is accepted.
fn tdate(v: &Value) -> Result<i64> {
    match v {
        Value::Tag(0, inner) => parse_utc(as_text(inner)?),
        _ => Err(malformed("expected_tdate")),
    }
}

/// Render unix seconds as `YYYY-MM-DDThh:mm:ssZ`. Years outside 0000..=9999 have no such spelling and are refused.
pub fn format_utc(secs: i64) -> Result<String> {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    if !(0..=9999).contains(&y) {
        return Err(malformed("time_out_of_range"));
    }
    Ok(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

/// Parse `YYYY-MM-DDThh:mm:ssZ` (UTC, no fraction, no offset) to unix seconds.
pub fn parse_utc(s: &str) -> Result<i64> {
    let b = s.as_bytes();
    if !s.is_ascii()
        || b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(malformed("tdate_format"));
    }
    let n = |r: std::ops::Range<usize>| -> Result<i64> {
        s[r].parse::<i64>().map_err(|_| malformed("tdate_digits"))
    };
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return Err(malformed("tdate_range"));
    }
    // days from civil (Howard Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Ok(days * 86400 + h * 3600 + mi * 60 + se)
}

// ---- COSE ----------------------------------------------------------------------------------

struct CoseHeader {
    alg: i64,
}

fn protected_alg(protected: &[u8]) -> Result<CoseHeader> {
    let v = parse(protected)?;
    let Value::Map(m) = v else {
        return Err(malformed("cose_protected_not_map"));
    };
    let mut alg = None;
    for (k, val) in m {
        if k == Value::Integer(1.into()) {
            if alg.is_some() {
                return Err(malformed("duplicate_alg"));
            }
            let Value::Integer(i) = val else {
                return Err(malformed("alg_type"));
            };
            alg = Some(i64::try_from(i).map_err(|_| malformed("alg_range"))?);
        }
    }
    Ok(CoseHeader {
        alg: alg.ok_or_else(|| malformed("missing_alg"))?,
    })
}

pub(crate) fn sig_structure(context: &str, protected: &[u8], payload: &[u8]) -> Vec<u8> {
    enc(&Value::Array(vec![
        Value::Text(context.into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// Parse the COSE device key: crv 1 (P-256, 32-byte coordinates) or
/// crv 2 (P-384, 48-byte coordinates) — any other curve, or a private
/// part, is refused.
pub(crate) fn cose_key(v: &Value) -> Result<EcKey> {
    let Value::Map(m) = v else {
        return Err(malformed("cose_key_not_map"));
    };
    /// The COSE_Key members the parse collects: kty (label 1), the
    /// -1/-2/-3 slots (curve-or-pub, x, y), and the declared alg
    /// (label 3) carried on the OKP and AKP forms (issue #131).
    type CoseSlots = (
        Option<Value>,
        Option<Value>,
        Option<Value>,
        Option<Value>,
        Option<Value>,
    );
    let (mut kty, mut crv, mut x, mut y, mut alg): CoseSlots = (None, None, None, None, None);
    for (k, val) in m {
        let Value::Integer(k) = k else { continue };
        match i64::try_from(*k).unwrap_or(i64::MAX) {
            1 => kty = Some(val.clone()),
            -1 => crv = Some(val.clone()),
            -2 => x = Some(val.clone()),
            -3 => y = Some(val.clone()),
            // The AKP public key rides label -1 (RFC 9964) — the same
            // label EC2 uses for its curve. Both are collected; the kty
            // below decides which reading applies.
            -4 => return Err(policy("cose_key_has_private_part")),
            // The declared algorithm (label 3, RFC 9053 §1.2.3):
            // carried on the OKP and AKP forms (issue #131) —
            // algorithms are recorded on keys, never inferred from byte
            // lengths, so the downstream consumer maps the declaration
            // and validates it against the key's size.
            3 => alg = Some(val.clone()),
            _ => {}
        }
    }
    // AKP first: kty 7 with its public key at -1 (the label EC2 reads as
    // the curve). The two shapes share the label, so the kty decides.
    if kty == Some(Value::Integer(7.into())) {
        let Value::Bytes(key) = crv
            .clone()
            .ok_or_else(|| malformed("akp_key_pub_missing"))?
        else {
            return Err(malformed("akp_key_pub_missing"));
        };
        // The declared alg rides label 3 as a COSE integer (ML-DSA's
        // identifiers are negative — ML-DSA-44 -77, -65 -78, -87 -79)
        // carried verbatim: the downstream consumer maps the
        // declaration explicitly and validates it against the key's
        // size (the FIPS 204 bijection), refusing a missing,
        // unsupported, or inconsistent declaration (issue #131).
        let alg = alg
            .as_ref()
            .and_then(Value::as_integer)
            .and_then(|i| i64::try_from(i).ok());
        return Ok(EcKey::Akp { alg, key });
    }
    if kty != Some(Value::Integer(2.into())) {
        // OKP: kty 1, the curve at -1, the raw public key at -2
        // (issue #126: read the shape — Ed448 is curve 7).
        if kty == Some(Value::Integer(1.into())) {
            let crv_num = crv
                .as_ref()
                .and_then(Value::as_integer)
                .and_then(|i| i64::try_from(i).ok())
                .ok_or_else(|| malformed("okp_key_crv_missing"))?;
            let Value::Bytes(key) = x.clone().ok_or_else(|| malformed("okp_key_x_missing"))? else {
                return Err(malformed("okp_key_x_missing"));
            };
            // The declared alg (label 3) validates the curve rather than
            // being derived from it — Ed448's COSE alg is -483 (RFC 9053
            // §7.1). Carried for the consumer to map (issue #131).
            let alg = alg
                .as_ref()
                .and_then(Value::as_integer)
                .and_then(|i| i64::try_from(i).ok());
            return Ok(EcKey::Okp {
                alg,
                crv: crv_num,
                key,
            });
        }
        return Err(policy("device_key_not_ec"));
    }
    let expected = match crv {
        Some(Value::Integer(c)) => match i64::try_from(c).unwrap_or(i64::MAX) {
            1 => (32, "p256"),
            2 => (48, "p384"),
            _ => return Err(policy("device_key_unsupported_crv")),
        },
        _ => return Err(malformed("cose_key_crv")),
    };
    let (Some(Value::Bytes(x)), Some(Value::Bytes(y))) = (x, y) else {
        return Err(malformed("cose_key_xy"));
    };
    if x.len() != expected.0 || y.len() != expected.0 {
        return Err(malformed("cose_key_xy_len"));
    }
    let mut sec1 = vec![4u8];
    sec1.extend(x);
    sec1.extend(y);
    EcKey::from_sec1_bytes(&sec1).map_err(|_| malformed("device_key_off_curve"))
}

/// The COSE_Key parse, exposed for the integration tests (issue #126's
/// OKP/AKP shapes): the tests drive the same parser the device-key
/// path uses, not a copy.
#[doc(hidden)]
pub fn cose_key_for_test(v: &Value) -> Result<EcKey> {
    cose_key(v)
}

#[doc(hidden)]
impl EcKey {
    /// The raw ECDSA verify, exposed for the integration tests' fail-
    /// closed assertions.
    pub fn verify_for_test(&self, tbs: &[u8], sig: &[u8]) -> Result<()> {
        self.verify(tbs, sig)
    }

    /// The P-256 view, exposed for the integration tests.
    pub fn try_p256_for_test(&self) -> Result<p256::PublicKey> {
        self.try_p256()
    }
}

/// The issuerAuth chain's leaf: an EC public key on either accepted
/// curve — the SEC1 length decides (65 bytes P-256, 97 bytes P-384).
pub(crate) fn leaf_key(der: &[u8]) -> Result<EcKey> {
    let cert = x509_cert::Certificate::from_der(der).map_err(|_| malformed("x5chain_cert"))?;
    let spki = cert.tbs_certificate.subject_public_key_info;
    spki.to_der().map_err(|_| malformed("x5chain_spki"))?;
    EcKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
        .map_err(|_| policy("issuer_key_not_ec"))
}

fn x5chain(unprotected: &Value) -> Result<Vec<Vec<u8>>> {
    let Value::Map(m) = unprotected else {
        return Err(malformed("unprotected_not_map"));
    };
    let mut found = None;
    for (k, v) in m {
        if *k == Value::Integer(33.into()) {
            if found.is_some() {
                return Err(malformed("duplicate_x5chain"));
            }
            found = Some(v);
        }
    }
    match found.ok_or_else(|| policy("missing_x5chain"))? {
        Value::Bytes(b) => Ok(vec![b.clone()]),
        Value::Array(a) if !a.is_empty() => {
            a.iter().map(|c| as_bytes(c).map(|b| b.to_vec())).collect()
        }
        _ => Err(malformed("x5chain_shape")),
    }
}

// ---- verification --------------------------------------------------------------------------

/// Verify a DeviceResponse. All documents must verify; any failure rejects the response.
pub fn verify_device_response(response: &[u8], p: &Params) -> Result<Vec<MdocVerified>> {
    let root = parse(response)?;
    let root = text_map(&root)?;
    only(&root, &["version", "documents", "documentErrors", "status"])?;
    if as_text(get(&root, "version")?)? != "1.0" {
        return Err(policy("unsupported_version"));
    }
    if *get(&root, "status")? != Value::Integer(0.into()) {
        return Err(policy("response_status_not_ok"));
    }
    let docs = as_array(get(&root, "documents")?)?;
    if docs.is_empty() || docs.len() > MAX_DOCS {
        return Err(policy("document_count"));
    }
    docs.iter().map(|d| verify_document(d, p)).collect()
}

fn digest(alg: &str, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match alg {
        "SHA-256" => Sha256::digest(data).to_vec(),
        "SHA-384" => Sha384::digest(data).to_vec(),
        "SHA-512" => Sha512::digest(data).to_vec(),
        _ => return Err(policy("digest_algorithm")),
    })
}

fn verify_document(doc: &Value, p: &Params) -> Result<MdocVerified> {
    let doc = text_map(doc)?;
    only(&doc, &["docType", "issuerSigned", "deviceSigned", "errors"])?;
    let doc_type = as_text(get(&doc, "docType")?)?.to_owned();
    if let Some(allowed) = p.expected_doc_types {
        if !allowed.contains(&doc_type.as_str()) {
            return Err(policy("doc_type_not_requested"));
        }
    }
    let issuer_signed = text_map(get(&doc, "issuerSigned")?)?;
    only(&issuer_signed, &["nameSpaces", "issuerAuth"])?;

    // --- issuerAuth: COSE_Sign1 over the MSO
    let ia = as_array(get(&issuer_signed, "issuerAuth")?)?;
    if ia.len() != 4 {
        return Err(malformed("issuer_auth_shape"));
    }
    let protected = as_bytes(&ia[0])?;
    let alg = protected_alg(protected)?.alg;
    if alg != -7 && alg != -35 {
        return Err(policy("issuer_alg_not_ecdsa"));
    }
    let chain = x5chain(&ia[1])?;
    let payload = as_bytes(&ia[2])?;
    let key = leaf_key(&chain[0])?;
    verify_cose_ecdsa(
        &key,
        &sig_structure("Signature1", protected, payload),
        as_bytes(&ia[3])?,
        Some(alg),
    )?;

    // --- MSO
    let mso = parse(payload)?;
    let mso_bytes = tag24(&mso)?;
    let mso = parse(mso_bytes)?;
    let mso = text_map(&mso)?;
    if as_text(get(&mso, "version")?)? != "1.0" {
        return Err(policy("mso_version"));
    }
    // The MSO's Token Status List reference (issue #160, the German
    // guidelines' V-19/V-20): the `status.status_list` member carries
    // `{uri, idx}` — the same shape the SD-JWT path parses. The
    // reference is extracted here; the caller (the plugin's status
    // pipeline) fetches the list token, verifies it against the
    // revocation service's trust anchor, and evaluates the bit at idx.
    // A malformed status member still refuses: it is not the same as
    // no status (the #82 finding), and the caller fails closed when a
    // required status cannot be checked.
    let mdoc_status = match get(&mso, "status") {
        Err(_) => None,
        Ok(status) => {
            let status = text_map(status)?;
            let status_list = get(&status, "status_list")
                .map_err(|_| malformed("mso_status_without_status_list"))?;
            let status_list = text_map(status_list)?;
            let idx = match get(&status_list, "idx")? {
                Value::Integer(i) => {
                    u64::try_from(*i).map_err(|_| malformed("mso_status_idx_not_unsigned"))?
                }
                _ => return Err(malformed("mso_status_idx_not_integer")),
            };
            let uri = as_text(get(&status_list, "uri")?)?.to_owned();
            if !crate::sdjwt::valid_status_uri(&uri) {
                return Err(malformed("mso_status_uri_invalid"));
            }
            Some(crate::sdjwt::StatusRef { idx, uri })
        }
    };
    let dig_alg = as_text(get(&mso, "digestAlgorithm")?)?.to_owned();
    if as_text(get(&mso, "docType")?)? != doc_type {
        return Err(policy("doc_type_mismatch"));
    }
    let vi = text_map(get(&mso, "validityInfo")?)?;
    let validity = Validity {
        signed: tdate(get(&vi, "signed")?)?,
        valid_from: tdate(get(&vi, "validFrom")?)?,
        valid_until: tdate(get(&vi, "validUntil")?)?,
    };
    if p.now < validity.valid_from {
        return Err(policy("not_yet_valid"));
    }
    if p.now >= validity.valid_until {
        return Err(policy("expired"));
    }
    // 18013-5 §9.1.2.4 / the German PID guidelines' V-18: `signed` is
    // when the issuer signed the MSO, so it cannot be in the future.
    // Every sibling path already refuses a future issuance timestamp
    // (SD-JWT's iat, the status list's iat, the WRPRC's iat); the mdoc
    // path parsed the value and never compared it (PR #162's finding).
    // No leeway, matching the validFrom/validUntil checks beside it.
    if validity.signed > p.now {
        return Err(policy("signed_in_future"));
    }
    let dki = text_map(get(&mso, "deviceKeyInfo")?)?;
    let device_key = cose_key(get(&dki, "deviceKey")?)?;

    // --- element digests
    let value_digests = text_map(get(&mso, "valueDigests")?)?;
    let ns_items = text_map(get(&issuer_signed, "nameSpaces")?)?;
    let mut elements: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let mut total = 0usize;
    for (ns, items) in ns_items {
        let Value::Map(digests) = *value_digests
            .get(&ns)
            .ok_or_else(|| policy("namespace_not_in_mso"))?
        else {
            return Err(malformed("value_digests_not_map"));
        };
        let mut seen_ids: HashSet<i128> = HashSet::new();
        let out = elements.entry(ns.clone()).or_default();
        for item in as_array(items)? {
            total += 1;
            if total > MAX_ITEMS {
                return Err(policy("too_many_items"));
            }
            let inner = tag24(item)?;
            let it = parse(inner)?;
            let it = text_map(&it)?;
            let Value::Integer(id) = get(&it, "digestID")? else {
                return Err(malformed("digest_id"));
            };
            let id = *id;
            if !seen_ids.insert(i128::from(id)) {
                return Err(policy("duplicate_digest_id"));
            }
            if as_bytes(get(&it, "random")?)?.len() < MIN_RANDOM {
                return Err(policy("salt_too_short"));
            }
            let name = as_text(get(&it, "elementIdentifier")?)?.to_owned();
            let want = digests
                .iter()
                .find(|(k, _)| *k == Value::Integer(id))
                .map(|(_, v)| v)
                .ok_or_else(|| policy("digest_id_not_in_mso"))?;
            // digest is over the tag-24 encoded IssuerSignedItemBytes
            let got = digest(
                &dig_alg,
                &enc(&Value::Tag(24, Box::new(Value::Bytes(inner.to_vec())))),
            )?;
            if as_bytes(want)? != got.as_slice() {
                return Err(Error::Integrity("element_digest".into()));
            }
            let value = get(&it, "elementValue")?.clone();
            if out.insert(name, value).is_some() {
                return Err(policy("duplicate_element"));
            }
        }
    }

    // --- DeviceAuth
    let ds = text_map(get(&doc, "deviceSigned")?)?;
    only(&ds, &["nameSpaces", "deviceAuth"])?;
    let dns = get(&ds, "nameSpaces")?;
    // The German PID guidelines' V-17 (issue #160's umbrella): the
    // device-signed name spaces must be an EMPTY map — the PID data
    // comes only from the issuer-signed elements (this verifier's
    // `elements` extraction reads issuerSigned.nameSpaces via the MSO
    // digests, never deviceSigned), and a wallet presenting
    // device-signed data alongside the PID presents data this
    // verifier must not accept as credential content. The transcript
    // still splices the (empty) DeviceNameSpacesBytes, so the device
    // signature binds exactly what the wallet presented.
    // The nameSpaces member is DeviceNameSpacesBytes (tag-24 wrapped):
    // the emptiness check applies to the DECODED map inside, and the
    // transcript splice stays the original bytes.
    {
        let decoded = parse(tag24(dns)?)?;
        if let Value::Map(m) = decoded {
            if !m.is_empty() {
                return Err(policy("device_signed_namespaces_not_empty"));
            }
        }
    }
    let dns_bytes = tag24(dns)?.to_vec();
    let da = text_map(get(&ds, "deviceAuth")?)?;
    let transcript = tag24(&parse(p.session_transcript_bytes)?)?.to_vec();
    // DeviceAuthenticationBytes = #6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes])
    // The transcript is spliced in as raw bytes so it is not re-encoded.
    let mut da_inner = vec![0x84];
    da_inner.extend(enc(&Value::Text("DeviceAuthentication".into())));
    da_inner.extend(&transcript);
    da_inner.extend(enc(&Value::Text(doc_type.clone())));
    da_inner.extend(enc(&Value::Tag(24, Box::new(Value::Bytes(dns_bytes)))));
    let da_bytes = enc(&Value::Tag(24, Box::new(Value::Bytes(da_inner))));

    match (da.get("deviceSignature"), da.get("deviceMac"), da.len()) {
        (Some(sig), None, 1) => {
            let a = as_array(sig)?;
            if a.len() != 4 || !matches!(a[2], Value::Null) {
                return Err(malformed("device_signature_shape"));
            }
            empty_map(&a[1])?;
            let prot = as_bytes(&a[0])?;
            let alg = protected_alg(prot)?.alg;
            if alg != -7 && alg != -35 {
                return Err(policy("device_alg_not_ecdsa"));
            }
            verify_cose_ecdsa(
                &device_key,
                &sig_structure("Signature1", prot, &da_bytes),
                as_bytes(&a[3])?,
                Some(alg),
            )?;
        }
        (None, Some(mac), 1) => {
            let DeviceKeyAuth::Mac { ereader } = &p.device_auth else {
                return Err(policy("device_mac_not_accepted"));
            };
            let a = as_array(mac)?;
            if a.len() != 4 || !matches!(a[2], Value::Null) {
                return Err(malformed("device_mac_shape"));
            }
            empty_map(&a[1])?;
            let prot = as_bytes(&a[0])?;
            if protected_alg(prot)?.alg != 5 {
                return Err(policy("device_mac_alg_not_hmac256"));
            }
            let device_p256 = device_key.try_p256()?;
            let z = diffie_hellman(ereader.to_nonzero_scalar(), device_p256.as_affine());
            let salt = Sha256::digest(p.session_transcript_bytes);
            let hk = Hkdf::<Sha256>::new(Some(&salt), z.raw_secret_bytes());
            let mut k = zeroize::Zeroizing::new([0u8; 32]);
            hk.expand(b"EMacKey", &mut *k)
                .map_err(|_| Error::Crypto("hkdf".into()))?;
            let tbm = enc(&Value::Array(vec![
                Value::Text("MAC0".into()),
                Value::Bytes(prot.to_vec()),
                Value::Bytes(vec![]),
                Value::Bytes(da_bytes),
            ]));
            use hmac::{Hmac, KeyInit, Mac};
            let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&*k)
                .map_err(|_| Error::Crypto("hmac key".into()))?;
            m.update(&tbm);
            m.verify_slice(as_bytes(&a[3])?)
                .map_err(|_| Error::Integrity("device_mac".into()))?;
        }
        _ => return Err(policy("device_auth_shape")),
    }

    Ok(MdocVerified {
        doc_type,
        status: mdoc_status,
        elements,
        issuer: MdocIssuer { x5c_der: chain },
        validity,
        device_key,
    })
}
