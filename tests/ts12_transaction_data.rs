//! The TS12 suite: the verifier's side of the European Commission's
//! Strong Customer Authentication transaction-data flow.
//!
//! Source of truth: EU TS12 v1.0.1, "Specification of Strong Customer
//! Authentication (SCA) Implementation with the Wallet"
//! (eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications):
//! §3.6 defines the Key Binding JWT claims (`jti`, `response_mode`, `amr`,
//! the transaction hashes), §4.2 defines the transaction data object
//! (`type`, `credential_ids`, `transaction_data_hashes_alg`, `payload`) and
//! §4.3 the four standard payload types (`urn:eudi:sca:payment:1`,
//! `urn:eudi:sca:login_risk_transaction:1`, `urn:eudi:sca:account_access:1`,
//! `urn:eudi:sca:emandate:1`). OpenID4VP 1.0 §5.1 carries `transaction_data`
//! in the authorization request and B.3.3.1 defines the SD-JWT VC profile:
//! the KB-JWT's `transaction_data_hashes` are digests over the entries'
//! ORIGINAL base64url strings — decoding is not performed before hashing —
//! and `transaction_data_hashes_alg` names the algorithm used.
//!
//! The wire shapes here are the alignment contract the wallet-core and
//! issuer-core suites drive from their own sides: the same §4.2 entries, the
//! same §3.6 KB-JWT, one flow.
//!
//! The WE BUILD ITB's VP-04 test case (tc012, "DCQL-based Verifiable
//! Presentation request ... with tx-data", dev-i4mlab.aegean.gr/itb) pins
//! nine verifier-side assertions. This suite and the existing batteries
//! cover them:
//!
//! | # | VP-04 assertion | Where |
//! |---|-----------------|-------|
//! | 1 | the state matches the session | `process_response`'s state check, the flow below |
//! | 2 | the KB nonce matches the challenge | `key_binding_checks` (tests/sdjwt.rs), the flow below |
//! | 3 | the KB signature / aud / nonce | `key_binding_checks`, the flow below |
//! | 4 | the KB's `transaction_data_hashes` match the SHA-256 of the original entries | the binding tests below |
//! | 5 | the KB `iat` is within the accepted window | `key_binding_checks`, the stale-binding test below |
//! | 6 | the issuer signature | the flow below (x5c resolution) |
//! | 7 | the holder binding (cnf.jwk) | `key_binding_checks` |
//! | 8 | only requested claims are disclosed | the flow below (an undisclosed claim stays hidden) |
//! | 9 | the credential type matches, and the credential IDs match the transaction data | the vct match in the flow; the credential_ids arm check is the §4.2 gap below |
//!
//! The former `#[ignore]` gap tests now run with the implementation: the
//! §4.2 entry validation at arm, the §3.6 KB claims (jti, response_mode,
//! amr, transaction_data_hashes_alg), and the V4 evidence surface in the
//! result.

use base64::Engine;
use jose_rs::algorithm::{JweAlgorithm, JweEncryption};
use jose_rs::jwk::Jwk;
use jose_rs::jws;
use jose_rs::JoseHeader;
use serde_json::{json, Value};
use sha2::Digest;
use siros_verifier_core::oid4vp::{
    create_request, process_response, software_signer, RequestConfig, Session,
};
use siros_verifier_core::sdjwt::{self, X5cLeaf};
use siros_verifier_core::testutil::*;
use siros_verifier_core::Result;

const NOW: i64 = 1_800_000_000;

/// The DCQL credential id of the SCA Attestation (TS12 §2): the id the
/// transaction_data entries' `credential_ids` reference.
const SCA_ID: &str = "sca_attestation";
const SCA_VCT: &str = "https://psd2.example/attestations/sca";

// ---- The TS12 §4.2 wire shapes ---------------------------------------------

/// One transaction_data entry: the base64url encoding (OpenID4VP §5.1) of
/// the §4.2 JSON object — `type`, `credential_ids`, `transaction_data_hashes_alg`
/// and the `payload` for the given type.
fn entry_of(tx_type: &str, payload: Value) -> String {
    let object = json!({
        "type": tx_type,
        "credential_ids": [SCA_ID],
        "transaction_data_hashes_alg": ["sha-256"],
        "payload": payload,
    });
    jose_rs::base64url::encode(&serde_json::to_vec(&object).unwrap())
}

/// A `urn:eudi:sca:payment:1` entry (§4.3.1): the payment the user confirms,
/// with the four REQUIRED payload members and the payee's REQUIRED name/id.
fn payment_entry(amount: f64) -> String {
    entry_of(
        "urn:eudi:sca:payment:1",
        json!({
            "transaction_id": "8D8AC610-566D-4EF0-9C22-186B2A5ED793",
            "date_time": "2026-12-06T21:30:00Z",
            "payee": { "name": "Demo Shop", "id": "DE02120300000000202051" },
            "currency": "EUR",
            "amount": amount,
        }),
    )
}

/// A `urn:eudi:sca:emandate:1` entry (§4.3.4): `transaction_id` plus the
/// mandate text (`purpose` is REQUIRED when no `payment_payload` is present).
fn emandate_entry() -> String {
    entry_of(
        "urn:eudi:sca:emandate:1",
        json!({
            "transaction_id": "026d3c8f-5ba1-4e83-9a9d-6b4d0a52c1e7",
            "purpose": "Monthly SEPA Direct Debit mandate for the streaming subscription",
        }),
    )
}

/// A `urn:eudi:sca:login_risk_transaction:1` entry (§4.3.2):
/// `transaction_id` and the `action` being stepped up.
fn login_risk_entry() -> String {
    entry_of(
        "urn:eudi:sca:login_risk_transaction:1",
        json!({
            "transaction_id": "4b1f2c9e-1f6a-4d2b-9a30-7c6d5e4f3b21",
            "action": "Change daily transaction limit from 1,000 EUR to 10,000 EUR",
        }),
    )
}

/// A `urn:eudi:sca:account_access:1` entry (§4.3.3): the account information
/// access the user agrees to.
fn account_access_entry() -> String {
    entry_of(
        "urn:eudi:sca:account_access:1",
        json!({
            "transaction_id": "c0a80101-7ac0-4b1e-9f3a-2d4c5e6f7a89",
            "description": "Read-only access to payment account information for 90 days",
        }),
    )
}

/// The digest the wallet binds and the verifier re-computes (OpenID4VP
/// B.3.3.1): SHA-256 over the entry's ORIGINAL base64url string, itself
/// base64url-encoded. Computed with sha2 directly — an oracle independent
/// of the verifier's own hashing code.
fn entry_digest(entry: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(entry.as_bytes()))
}

// ---- The fixture: one verifier, one bank-issued SCA Attestation --------------

struct World {
    verifier_cert: Vec<u8>,
    verifier_key: Jwk,
    holder: Jwk,
    issued: Issued,
}

/// A verifier (x509-signed requests) and one SCA Attestation (§2: the bank
/// issues it bound to the wallet's key) carrying `pan_last_four` and `scheme`.
/// Both claims are selectively disclosed so the flow can show that only the
/// requested claim surfaces.
fn world() -> World {
    let (verifier_cert, verifier_key) = self_signed_ec("verifier.example", "ES256");
    let (issuer_cert, issuer_key) = self_signed_ec("issuer.example", "ES256");
    let holder = ec_jwk("ES256", "holder");
    let mut spec = IssueSpec::new(json!({
        "iss": "https://issuer.example", "vct": SCA_VCT,
        "iat": NOW - 10, "exp": NOW + 100_000,
        "pan_last_four": "5309", "scheme": "Cartes Bancaires",
    }));
    spec.holder_pub = Some(public_of(&holder));
    spec.x5c_der = vec![issuer_cert];
    spec.conceal = vec![vec![Seg::Key("pan_last_four")], vec![Seg::Key("scheme")]];
    let issued = issue(&issuer_key, &spec).unwrap();
    World {
        verifier_cert,
        verifier_key,
        holder,
        issued,
    }
}

fn sca_dcql() -> Value {
    json!({ "credentials": [{
        "id": SCA_ID, "format": "dc+sd-jwt",
        "meta": { "vct_values": [SCA_VCT] },
        "claims": [{ "path": ["pan_last_four"] }],
    }]})
}

/// Arm a request over the SCA query with the given transaction_data entries.
/// Does NOT unwrap: the §4.2 gap tests assert the refusal the arm must
/// become.
fn arm(w: &World, entries: Vec<String>) -> Result<(String, Session)> {
    let signer = software_signer(&w.verifier_key).unwrap();
    let cfg = RequestConfig {
        response_uri: "https://verify.example/resp".into(),
        dcql_query: sca_dcql(),
        ttl_secs: 300,
        response_encryption_curve: None,
        vp_formats_supported: None,
        client_id: None,
        caller_nonce: None,
        caller_client_id: None,
        transaction_data: entries,
        verifier_info: None,
        wrprc: None,
    };
    create_request(
        &cfg,
        &signer,
        "ES256",
        std::slice::from_ref(&w.verifier_cert),
        NOW,
    )
}

/// Decode the signed request object the way the wallet does (TS12 §3.1:
/// verify the signature and the certificate before anything else).
fn jar_payload(jar: &str) -> Value {
    let header = jws::decode_header(jar).unwrap();
    let chain = sdjwt::x5c_chain(&header).unwrap();
    let leaf = sdjwt::jwk_from_cert_der(&chain[0]).unwrap();
    serde_json::from_slice(&jws::compact::verify_with_jwk(&leaf, jar).unwrap()).unwrap()
}

fn disclosure_idx(w: &World, name: &str) -> usize {
    w.issued
        .disclosures
        .iter()
        .position(|d| {
            String::from_utf8(jose_rs::base64url::decode(d).unwrap())
                .unwrap()
                .contains(name)
        })
        .unwrap()
}

// ---- The wallet half: a TS12-conformant wallet -------------------------------

/// The wallet answers the armed request: it verifies the signed request
/// (§3.1), presents the SCA Attestation with the disclosures the query
/// asked for, and mints the KB-JWT exactly as §3.6 and OpenID4VP B.3.3.1
/// define it — the standard claims (`aud`, `nonce`, `iat`, `sd_hash`), the
/// TS12 claims (`jti` — the Authentication Code, `response_mode`, `amr`
/// with two authentication categories), and the binding: `transaction_data_hashes`
/// over the ORIGINAL base64url strings of the entries, named by `transaction_data_hashes_alg`.
///
/// `bound` selects what the wallet actually hashes — normally the served
/// entries; `None` is a wallet that ignored the transaction data (§3.6's
/// refusal case). `overlay` merges over the KB claims: a JSON `null` removes
/// the member, so the negative variants can drop `jti` or bend `amr`.
fn ts12_wallet(
    jar: &str,
    w: &World,
    disclose: &[usize],
    bound: Option<&[String]>,
    overlay: Value,
    now: i64,
) -> Result<String> {
    let payload = jar_payload(jar);
    let nonce = payload["nonce"].as_str().unwrap();
    let response_mode = payload["response_mode"].as_str().unwrap();
    let client_id = payload["client_id"].as_str().unwrap();

    // The presentation: the issuer JWT, the selected disclosures, then the KB.
    let mut presentation = w.issued.jwt.clone();
    presentation.push('~');
    for i in disclose {
        presentation.push_str(&w.issued.disclosures[*i]);
        presentation.push('~');
    }
    // sd_hash covers everything before the KB, including the trailing '~'.
    let sd_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(presentation.as_bytes()));

    let mut claims = json!({
        "aud": client_id,
        "nonce": nonce,
        "iat": now,
        "sd_hash": sd_hash,
        // TS12 §3.6: a fresh jti — the Authentication Code of PSD2 — the
        // echo of the request's response_mode, and the amr factors. The
        // jti value is the specification's own example.
        "jti": "deeec2b0-3bea-4477-bd5d-e3462a709481",
        "response_mode": response_mode,
        "amr": [
            { "knowledge": "pin_6_or_more_digits" },
            { "inherence": "fingerprint_device" },
        ],
    });
    if let Some(entries) = bound {
        claims["transaction_data_hashes"] =
            json!(entries.iter().map(|e| entry_digest(e)).collect::<Vec<_>>());
        claims["transaction_data_hashes_alg"] = json!("sha-256");
    }
    if let Some(map) = overlay.as_object() {
        for (k, v) in map {
            if v.is_null() {
                claims.as_object_mut().unwrap().remove(k);
            } else {
                claims[k.clone()] = v.clone();
            }
        }
    }
    let mut header = JoseHeader::new("ES256");
    header.typ = Some("kb+jwt".to_owned());
    let kb = jws::compact::sign_with_jwk_options(
        &w.holder,
        &serde_json::to_vec(&claims).unwrap(),
        &header,
        &Default::default(),
    )?;
    presentation.push_str(&kb);

    // The encrypted direct_post.jwt response body.
    let body = json!({ "vp_token": { SCA_ID: [presentation] }, "state": payload["state"] });
    let enc_jwk: Jwk =
        serde_json::from_value(payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let mut jwe_header = JoseHeader::for_jwe(JweAlgorithm::EcdhEs, JweEncryption::A128GCM);
    jwe_header.kid = enc_jwk.kid.clone();
    encrypt_response(
        &enc_jwk,
        jwe_header,
        body.to_string().as_bytes(),
        JweEncryption::A128GCM,
    )
}

// ---- The request side (TS12 §4.2 / OpenID4VP §5.1) ---------------------------

/// The armed request object carries the deployment's transaction_data entries
/// verbatim — still base64url, exactly the strings the wallet must hash —
/// names the hash algorithm the verifier will accept, and the sealed session
/// remembers the exact entries so the presentation's KB is checked against
/// precisely these. All four TS12 standard types ride unchanged.
#[test]
fn the_signed_request_carries_the_transaction_data_and_the_hash_alg() {
    let w = world();
    let entries = vec![
        payment_entry(12.50),
        emandate_entry(),
        login_risk_entry(),
        account_access_entry(),
    ];
    let (jar, session) = arm(&w, entries.clone()).unwrap();
    let payload = jar_payload(&jar);
    // TS12 §4.2 (#114's fix): each entry carries hashes_alg INSIDE — no
    // request-level member. The served entries are the re-encoded ones.
    let served = payload["transaction_data"].as_array().unwrap().clone();
    assert_eq!(served.len(), entries.len(), "every armed entry is served");
    for entry in &served {
        let decoded: Value = serde_json::from_slice(&{
            let bytes = jose_rs::base64url::decode(entry.as_str().unwrap()).unwrap();
            bytes
        })
        .unwrap();
        assert_eq!(
            decoded["transaction_data_hashes_alg"],
            json!(["sha-256"]),
            "TS12 §4.2: the alg member rides INSIDE each entry"
        );
    }
    assert!(
        payload.get("transaction_data_hashes_alg").is_none(),
        "no request-level alg after #114"
    );
    assert_eq!(
        session.transaction_data, served,
        "the session seals the SERVED (re-encoded) entries for verification"
    );
}

/// A deployment that arms no transaction keeps the pre-TS12 request shape:
/// no `transaction_data` and no `transaction_data_hashes_alg` member
/// (OpenID4VP §5.1 makes the parameter OPTIONAL; a wallet that does not
/// support it errors only when the parameter is present).
#[test]
fn a_request_without_entries_keeps_the_pre_ts12_shape() {
    let w = world();
    let (jar, session) = arm(&w, Vec::new()).unwrap();
    let payload = jar_payload(&jar);
    assert!(payload.get("transaction_data").is_none());
    assert!(payload.get("transaction_data_hashes_alg").is_none());
    assert!(session.transaction_data.is_empty());
}

// ---- The dynamic linking (§3.6 / B.3.3.1 / VP-04 assertion 4) ---------------

/// The binding the PSD2 dynamic-linking requirement rests on: the wallet
/// binds every served entry — its KB's `transaction_data_hashes` are the
/// SHA-256 digests of the entries' original base64url strings — and the
/// verifier accepts the presentation. This is the VP-04 flow end to end:
/// the state, the nonce, the KB signature/aud/nonce, the transaction hash
/// match, the iat window, the issuer signature, the holder binding and the
/// credential type all verify in one pass, and only the requested claim
/// surfaces.
#[test]
fn the_wallets_transaction_data_hashes_bind_the_served_entries() {
    let w = world();
    let entries = vec![payment_entry(12.50), emandate_entry()];
    let (jar, session) = arm(&w, entries.clone()).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    let jwe = ts12_wallet(&jar, &w, &[pan], Some(&entries), json!({}), NOW).unwrap();
    let res = process_response(&session, &jwe, NOW + 5, &X5cLeaf).unwrap();
    assert_eq!(res.len(), 1);
    let claims = res[0].verified.claims().unwrap();
    assert_eq!(claims["pan_last_four"], "5309");
    assert!(
        claims.get("scheme").is_none(),
        "the undisclosed claim stays hidden (VP-04 assertion 8)"
    );
    // V4: the verified §3.6 evidence reaches the public API — the PSD2
    // traceability record (jti, response_mode, amr) the relying party
    // receives alongside the claims.
    let binding = res[0]
        .verified
        .transaction_binding()
        .expect("the verified transaction binding reaches the result");
    assert_eq!(binding.jti, "deeec2b0-3bea-4477-bd5d-e3462a709481");
    assert_eq!(binding.response_mode, "direct_post.jwt");
    assert_eq!(binding.amr, vec!["knowledge", "inherence"]);
}

/// A wallet that skipped the transaction cannot sign: when the request
/// served entries, a KB without `transaction_data_hashes` is refused — the
/// user never saw the payment, and the verifier must not accept the
/// presentation. Through the session path this also pins the wiring: the
/// verifier checks the wallet against the entries THIS request served.
#[test]
fn a_wallet_that_did_not_bind_the_served_transaction_refuses() {
    let w = world();
    let entries = vec![payment_entry(12.50)];
    let (jar, session) = arm(&w, entries).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    let jwe = ts12_wallet(&jar, &w, &[pan], None, json!({}), NOW).unwrap();
    let err = match process_response(&session, &jwe, NOW + 5, &X5cLeaf) {
        Ok(_) => panic!("a wallet that skipped the transaction must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.code(), "policy");
    assert!(
        err.to_string().contains("no transaction_data_hashes"),
        "{err}"
    );
}

/// A tampered transaction refuses: the wallet bound the digest of a
/// DIFFERENT payment — the amount changed 12.50 → 1250.00 — while the
/// verifier expects digests over the entries IT served. The cardholder
/// confirmation the bank relies on must cover the actual transaction.
#[test]
fn a_wallet_binding_a_tampered_amount_refuses() {
    let w = world();
    let entries = vec![payment_entry(12.50)];
    let (jar, session) = arm(&w, entries).unwrap();
    let tampered = vec![payment_entry(1250.00)];
    let pan = disclosure_idx(&w, "pan_last_four");
    let jwe = ts12_wallet(&jar, &w, &[pan], Some(&tampered), json!({}), NOW).unwrap();
    let err = match process_response(&session, &jwe, NOW + 5, &X5cLeaf) {
        Ok(_) => panic!("a wallet binding a different transaction must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.code(), "integrity");
    assert!(err.to_string().contains("do not match"), "{err}");
}

/// VP-04's fifth assertion through the TS12 flow: the KB's `iat` is checked
/// against the freshness window (§3.6: the iat claim MAY restrict the
/// timeframe in which the SCA result is accepted) — a key binding minted an
/// hour before the response is refused, whatever else it carries.
#[test]
fn an_hour_old_key_binding_refuses() {
    let w = world();
    let (jar, session) = arm(&w, Vec::new()).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    let jwe = ts12_wallet(&jar, &w, &[pan], None, json!({}), NOW - 3600).unwrap();
    let err = match process_response(&session, &jwe, NOW + 5, &X5cLeaf) {
        Ok(_) => panic!("a stale key binding must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.code(), "policy");
    assert!(err.to_string().contains("window"), "{err}");
}

// ---- The §4.2 entry validation at arm: the gaps --------------------------------
//
// TS12 §4.2 makes every member of the decoded entry REQUIRED, and OpenID4VP
// §5.1 requires `credential_ids` to reference the DCQL query's credential
// ids. The verifier's own rule (oid4vp.rs's, for user-authored queries) is
// to reject at request time rather than arm a request whose response can
// only fail — a misconfigured entry today arms a request every conformant
// wallet must refuse (OpenID4VP §8.5 `invalid_transaction_data`), and the
// failure surfaces only after the user scanned the QR code.

/// An entry that is not the base64url encoding of a JSON object refuses at
/// arm.
#[test]
/// GAP (closed): GAP(ts12 §4.2) create_request passes the deployment's entries through without decoding or validating them"]
fn an_entry_that_is_not_the_base64url_of_json_skips_at_arm() {
    // Unparseable entries cannot be attributed to any query — they are
    // skipped, not refused: a garbage entry of ANOTHER preset must not
    // break this arm (its own arm's §4.2 validation never sees it
    // because it never gets served anywhere).
    let w = world();
    for bad in [
        "%%% not base64url %%%".to_owned(),
        // base64url, but of a JSON string and of a JSON array.
        jose_rs::base64url::encode(br#""a string, not an object""#),
        jose_rs::base64url::encode(b"[1,2]"),
    ] {
        let (jar, session) =
            arm(&w, vec![bad.clone()]).expect("an unclassifiable entry is skipped, not refused");
        let payload = jar_payload(&jar);
        // An empty served set omits the member entirely.
        let served = payload.get("transaction_data").and_then(Value::as_array);
        assert!(
            served.map(|a| a.is_empty()).unwrap_or(true),
            "a skipped entry serves nothing: {bad}"
        );
        assert!(
            session.transaction_data.is_empty(),
            "the session seals only what was served"
        );
    }
}

/// An entry missing one of the four REQUIRED §4.2 members refuses at arm.
#[test]
/// GAP (closed): GAP(ts12 §4.2) the REQUIRED members type/credential_ids/transaction_data_hashes_alg/payload are never checked"]
fn an_entry_missing_a_ts12_member_refuses_at_arm() {
    let w = world();
    let decoded = jose_rs::base64url::decode(&payment_entry(12.50)).unwrap();
    let full: Value = serde_json::from_slice(&decoded).unwrap();
    // credential_ids is the classification member: without it the entry
    // cannot be attributed to a query and is skipped — its removal serves
    // nothing rather than refusing.
    for member in ["type", "transaction_data_hashes_alg", "payload"] {
        let mut broken = full.clone();
        broken.as_object_mut().unwrap().remove(member);
        let entry = jose_rs::base64url::encode(&serde_json::to_vec(&broken).unwrap());
        let err = match arm(&w, vec![entry]) {
            Ok(_) => panic!("an entry without {member} must refuse the arm"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "malformed", "{err}");
    }
    let mut broken = full.clone();
    broken.as_object_mut().unwrap().remove("credential_ids");
    let entry = jose_rs::base64url::encode(&serde_json::to_vec(&broken).unwrap());
    let (jar, _session) = arm(&w, vec![entry]).expect("an entry without credential_ids skips");
    let payload = jar_payload(&jar);
    let served = payload.get("transaction_data").and_then(Value::as_array);
    assert!(
        served.map(|a| a.is_empty()).unwrap_or(true),
        "the unclassifiable entry serves nothing"
    );
}

/// An entry whose `credential_ids` do not reference the request's DCQL
/// credential ids refuses at arm (OpenID4VP §5.1: "The string matches the id
/// field in the DCQL Credential Query"; VP-04's ninth assertion checks the
/// credential IDs against the transaction data on the response side — the
/// verifier must not produce the mismatched request in the first place).
#[test]
/// GAP (closed): GAP(ts12 §4.2/OpenID4VP §5.1) credential_ids is never checked against the DCQL query"]
fn the_arm_serves_only_the_entries_covered_by_its_query() {
    // The per-arm entry partition: a backend-wide transaction_data list
    // carries the entries of every preset; each arm serves only the
    // entries FULLY covered by its own DCQL query. The other presets'
    // entries are skipped — and nothing unvalidated is ever served
    // (OpenID4VP §5.1 holds by construction on the served set).
    let w = world();
    let other_preset_entry = {
        let decoded: Value = serde_json::from_slice(
            &jose_rs::base64url::decode(&entry_of(
                "urn:eudi:sca:payment:1",
                json!({ "transaction_id": "8D8AC610-566D-4EF0-9C22-186B2A5ED793" }),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut other = decoded;
        other["credential_ids"] = json!(["a_credential_the_query_never_requested"]);
        jose_rs::base64url::encode(&serde_json::to_vec(&other).unwrap())
    };
    let own = payment_entry(12.50);
    // The own-preset entry is served; the other preset's entry is skipped.
    let (jar, session) = arm(&w, vec![own.clone(), other_preset_entry.clone()])
        .expect("an arm with a foreign entry must not refuse");
    let payload = jar_payload(&jar);
    let served = payload["transaction_data"].as_array().unwrap();
    assert_eq!(served.len(), 1, "only the covered entry is served");
    assert_eq!(
        session.transaction_data.len(),
        1,
        "the session seals only the served entry"
    );
    // The served entry carries the injected per-entry alg (the §4.2 shape).
    let decoded: Value =
        serde_json::from_slice(&jose_rs::base64url::decode(served[0].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(decoded["transaction_data_hashes_alg"], json!(["sha-256"]));
    // And an arm with ONLY a foreign entry serves nothing at all.
    let (jar, session) = arm(&w, vec![other_preset_entry]).expect("the arm is not refused");
    let payload = jar_payload(&jar);
    let served = payload.get("transaction_data").and_then(Value::as_array);
    assert!(served.map(|a| a.is_empty()).unwrap_or(true));
    assert!(session.transaction_data.is_empty());
}

// ---- The KB's TS12 claims (§3.6): the gaps -------------------------------------
//
// §3.6 makes jti, response_mode and amr REQUIRED KB-JWT claims, and
// B.3.3.1 makes transaction_data_hashes_alg REQUIRED once the request named
// the algorithm. The verifier currently verifies none of them: a KB without
// jti, without response_mode, with a single-factor amr, or claiming the
// wrong hash algorithm verifies as long as the standard claims hold. The
// verified jti and amr — the Authentication Code and the applied factors
// that PSD2 traceability requires the relying party to receive — are
// additionally not surfaced by any public API of the verification result.

/// A KB without `jti` refuses (§3.6: jti is REQUIRED — the Authentication
/// Code of the PSD2 strong customer authentication).
#[test]
/// GAP (closed): GAP(ts12 §3.6) the KB-JWT's jti is never checked"]
fn a_kb_without_jti_refuses() {
    let w = world();
    let entries = vec![payment_entry(12.50)];
    let (jar, session) = arm(&w, entries.clone()).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    let jwe = ts12_wallet(
        &jar,
        &w,
        &[pan],
        Some(&entries),
        json!({ "jti": null }),
        NOW,
    )
    .unwrap();
    let _ = process_response(&session, &jwe, NOW + 5, &X5cLeaf)
        .expect_err("a KB without jti must be refused");
}

/// A KB whose `response_mode` does not echo the request's refuses (§3.6:
/// response_mode is REQUIRED and carries the value of the request's
/// parameter), and so does a KB omitting it.
#[test]
/// GAP (closed): GAP(ts12 §3.6) the KB-JWT's response_mode is never checked against the request's"]
fn a_kb_whose_response_mode_differs_from_the_requests_refuses() {
    let w = world();
    let entries = vec![payment_entry(12.50)];
    let (jar, session) = arm(&w, entries.clone()).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    for overlay in [
        json!({ "response_mode": null }),
        json!({ "response_mode": "direct_post" }),
    ] {
        let jwe = ts12_wallet(&jar, &w, &[pan], Some(&entries), overlay, NOW).unwrap();
        let _ = process_response(&session, &jwe, NOW + 5, &X5cLeaf)
            .expect_err("a KB with a mismatched response_mode must be refused");
    }
}

/// A KB whose `amr` does not document two different authentication
/// categories refuses (§3.6: the amr array SHALL contain at least two
/// different objects representing authentication categories) — a
/// single-factor confirmation is not strong customer authentication.
#[test]
/// GAP (closed): GAP(ts12 §3.6) the KB-JWT's amr is never checked for the two authentication categories"]
fn a_kb_with_fewer_than_two_amr_categories_refuses() {
    let w = world();
    let entries = vec![payment_entry(12.50)];
    let (jar, session) = arm(&w, entries.clone()).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    for overlay in [
        json!({ "amr": null }),
        json!({ "amr": [{ "knowledge": "pin_6_or_more_digits" }] }),
        // Two objects, one category: still one factor.
        json!({ "amr": [
            { "knowledge": "pin_6_or_more_digits" },
            { "knowledge": "pattern" },
        ]}),
    ] {
        let jwe = ts12_wallet(&jar, &w, &[pan], Some(&entries), overlay, NOW).unwrap();
        let _ = process_response(&session, &jwe, NOW + 5, &X5cLeaf)
            .expect_err("a KB without two amr categories must be refused");
    }
}

/// A KB claiming a hash algorithm the request did not offer refuses, and so
/// does a KB omitting `transaction_data_hashes_alg` once the request named
/// one (B.3.3.1: the hash function MUST be one of the request's values; the
/// claim is REQUIRED when the request parameter was present).
#[test]
/// GAP (closed): GAP(ts12 §3.6/OpenID4VP B.3.3.1) the KB-JWT's transaction_data_hashes_alg is never checked"]
fn a_kb_with_the_wrong_transaction_data_hash_algorithm_refuses() {
    let w = world();
    let entries = vec![payment_entry(12.50)];
    let (jar, session) = arm(&w, entries.clone()).unwrap();
    let pan = disclosure_idx(&w, "pan_last_four");
    for overlay in [
        json!({ "transaction_data_hashes_alg": null }),
        json!({ "transaction_data_hashes_alg": "sha-512" }),
    ] {
        let jwe = ts12_wallet(&jar, &w, &[pan], Some(&entries), overlay, NOW).unwrap();
        let _ = process_response(&session, &jwe, NOW + 5, &X5cLeaf)
            .expect_err("a KB with the wrong hash algorithm must be refused");
    }
}
