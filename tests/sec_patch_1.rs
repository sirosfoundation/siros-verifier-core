//! The 2026-12-13 security-review patch #1's regression tests:
//! #135 (no raw-token logging), #139 (transaction hashes are SHA-256
//! independent of _sd_alg), #140 (the split-API mode guard), and
//! #141 (the reissue verifies the stored JAR first).

use serde_json::json;
use siros_verifier_core::oid4vp::{
    self, create_request, process_response, software_signer, RequestConfig,
};
use siros_verifier_core::sdjwt::X5cLeaf;
use siros_verifier_core::testutil::*;

#[test]
fn the_transaction_hashes_use_sha256_even_on_a_sha384_credential() {
    // #139: a compliant wallet's SHA-256 transaction hashes must match
    // on a sha-384 credential too — the disclosure's _sd_alg governs the
    // sd_hash, NOT the transaction binding. This test mints an
    // SHA-384-signed credential, serves a TS12 entry, and binds it with
    // SHA-256 transaction hashes as §3.6/B.3.3.1 require.
    let (verifier_cert, verifier_key) = self_signed_ec("verifier.example", "ES256");
    let (issuer_cert, issuer_key) = self_signed_ec("issuer.example", "ES384");
    let holder = ec_jwk("ES384", "holder");
    let mut spec = IssueSpec::new(json!({
        "iss": "https://issuer.example", "vct": "urn:eudi:sca:1",
        "iat": NOW - 10, "exp": NOW + 100_000,
        "pan_last_four": "5309",
    }));
    spec.holder_pub = Some(public_of(&holder));
    spec.x5c_der = vec![issuer_cert];
    spec.hash = HashAlg::Sha384;
    let issued = issue(&issuer_key, &spec).unwrap();
    let entries = vec![entry_of(
        "urn:eudi:sca:payment:1",
        json!({ "transaction_id": "8D8AC610-566D-4EF0-9C22-186B2A5ED793" }),
    )];
    let signer = software_signer(&verifier_key).unwrap();
    let cfg = RequestConfig {
        response_uri: "https://verify.example/resp".into(),
        dcql_query: sca_dcql(),
        ttl_secs: 300,
        response_encryption_curve: None,
        vp_formats_supported: None,
        client_id: None,
        caller_nonce: None,
        caller_client_id: None,
        transaction_data: entries.clone(),
        verifier_info: None,
        wrprc: None,
    };
    let (jar, session) = create_request(
        &cfg,
        &signer,
        "ES256",
        std::slice::from_ref(&verifier_cert),
        NOW,
    )
    .unwrap();
    let jwe = ts12_wallet(&jar, &issued, &holder, &entries, NOW).unwrap();
    let res = process_response(&session, &jwe, NOW + 5, &X5cLeaf).unwrap();
    assert_eq!(
        res.len(),
        1,
        "the SHA-384 credential's TS12 presentation verifies"
    );
    let binding = res[0]
        .verified
        .transaction_binding()
        .expect("the transaction binding is recorded");
    assert_eq!(binding.response_mode, "direct_post.jwt");
}

#[test]
fn the_split_api_refuses_an_encrypted_response_to_a_plain_session() {
    // #140: open_response must refuse a JWE for a session whose
    // response_mode is direct_post — the guard lives in the one-shot
    // process_response already; the split path was the hole.
    let (verifier_cert, verifier_key) = self_signed_ec("verifier.example", "ES256");
    let signer = software_signer(&verifier_key).unwrap();
    let cfg = RequestConfig {
        response_uri: "https://verify.example/resp".into(),
        dcql_query: sca_dcql(),
        ttl_secs: 300,
        response_encryption_curve: None,
        vp_formats_supported: None,
        client_id: None,
        caller_nonce: None,
        caller_client_id: None,
        transaction_data: vec![],
        verifier_info: None,
        wrprc: None,
    };
    let (_jar, mut session) = create_request(
        &cfg,
        &signer,
        "ES256",
        std::slice::from_ref(&verifier_cert),
        NOW,
    )
    .unwrap();
    session.response_mode = "direct_post".into();
    let err = match oid4vp::open_response(&session, "not-a-jwe", NOW + 1) {
        Ok(_) => panic!("an encrypted response to a plain session must refuse"),
        Err(e) => e,
    };
    assert!(
        err.to_string()
            .contains("does not permit an encrypted response"),
        "{err}"
    );
}

#[test]
fn the_reissue_refuses_a_tampered_stored_jar() {
    // #141: the reissue must verify the stored JAR before re-signing —
    // a flow-store writer who alters a payload member without
    // re-signing must not get the WRPAC key to sign the altered object.
    let (cert, key) = self_signed_ec("verifier.example", "ES256");
    let signer = software_signer(&key).unwrap();
    let chain = vec![cert.clone()];
    let header = {
        let mut h = jose_rs::JoseHeader::new("ES256");
        h.typ = Some("oauth-authz-req+jwt".into());
        h
    };
    let jar = jose_rs::jws::compact::sign_with_jwk_options(
        &key,
        &serde_json::to_vec(&json!({ "client_id": "x509_hash:abc", "nonce": "n1" })).unwrap(),
        &header,
        &jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true),
    )
    .unwrap();
    // Sanity: the intact JAR reissues.
    oid4vp::reissue_request_with_wallet_nonce(&jar, "walletnonce123", &signer, &chain).unwrap();
    // Tamper with one payload byte inside the compact JWS without
    // re-signing — the base64-decoded payload flips, the signature
    // no longer matches.
    let parts: Vec<&str> = jar.split('.').collect();
    let payload_b64 = jose_rs::base64url::decode(parts[1]).unwrap();
    let mut payload: serde_json::Value = serde_json::from_slice(&payload_b64).unwrap();
    payload["response_uri"] = json!("https://attacker.example/resp");
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        jose_rs::base64url::encode(&serde_json::to_vec(&payload).unwrap()),
        parts[2]
    );
    let err = match oid4vp::reissue_request_with_wallet_nonce(
        &tampered,
        "walletnonce123",
        &signer,
        &chain,
    ) {
        Ok(_) => panic!("a tampered JAR must not be re-signed"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("does not verify"),
        "the refusal names the failed verification: {err}"
    );
}

// The shared fixtures for this file's TS12 arm (mirrors the TS12 suite's
// minimal shape, keeping this file self-contained).
use jose_rs::jwk::Jwk;
use sha2::{Digest, Sha256};
use siros_verifier_core::sdjwt::HashAlg;

const NOW: i64 = 1_800_000_000;

fn entry_of(tx_type: &str, payload: serde_json::Value) -> String {
    let object = json!({
        "type": tx_type,
        "credential_ids": ["sca_attestation"],
        "transaction_data_hashes_alg": ["sha-256"],
        "payload": payload,
    });
    jose_rs::base64url::encode(&serde_json::to_vec(&object).unwrap())
}

fn sca_dcql() -> serde_json::Value {
    json!({ "credentials": [{
        "id": "sca_attestation", "format": "dc+sd-jwt",
        "meta": { "vct_values": ["urn:eudi:sca:1"] },
        "claims": [{ "path": ["pan_last_four"] }],
    }]})
}

fn ts12_wallet(
    jar: &str,
    issued: &Issued,
    holder: &Jwk,
    entries: &[String],
    now: i64,
) -> siros_verifier_core::Result<String> {
    use base64::Engine;
    let payload_b64 = jose_rs::base64url::decode(jar.split('.').nth(1).unwrap()).unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&payload_b64).unwrap();
    let nonce = payload["nonce"].as_str().unwrap();
    let client_id = payload["client_id"].as_str().unwrap();
    let mut presentation = issued.jwt.clone();
    presentation.push('~');
    for d in &issued.disclosures {
        presentation.push_str(d);
        presentation.push('~');
    }
    let sd_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha384::digest(presentation.as_bytes()));
    let claims = json!({
        "aud": client_id, "nonce": nonce, "iat": now, "sd_hash": sd_hash,
        "jti": "deeec2b0-3bea-4477-bd5d-e3462a709481",
        "response_mode": "direct_post.jwt",
        "amr": [{ "knowledge": "pin_6_or_more_digits" }, { "inherence": "fingerprint_device" }],
        "transaction_data_hashes": entries.iter().map(|e| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(e.as_bytes()))
        }).collect::<Vec<_>>(),
        "transaction_data_hashes_alg": "sha-256",
    });
    let mut header = jose_rs::JoseHeader::new("ES384");
    header.typ = Some("kb+jwt".into());
    let kb = jose_rs::jws::compact::sign_with_jwk_options(
        holder,
        &serde_json::to_vec(&claims).unwrap(),
        &header,
        &Default::default(),
    )?;
    presentation.push_str(&kb);
    let body =
        json!({ "vp_token": { "sca_attestation": [presentation] }, "state": payload["state"] });
    let enc_jwk: Jwk =
        serde_json::from_value(payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let mut jwe_header = jose_rs::JoseHeader::for_jwe(
        jose_rs::algorithm::JweAlgorithm::EcdhEs,
        jose_rs::algorithm::JweEncryption::A128GCM,
    );
    jwe_header.kid = enc_jwk.kid.clone();
    encrypt_response(
        &enc_jwk,
        jwe_header,
        body.to_string().as_bytes(),
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
}
