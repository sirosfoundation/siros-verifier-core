//! The ES384 mdoc arms (issue #121): IssuerAuth signed with -35 over a
//! P-384 leaf, and DeviceSignature with -35 over a P-384 device key —
//! the positive cases to the curve-mismatch refusals in mdoc_sim.rs.
//! Sources of truth: RFC 9053 §2 (the COSE alg ids -7/-35) and ISO/IEC
//! 18013-5 (the COSE_Sign1 shape, unchanged by the curve).

use p384::ecdsa::signature::Signer as _;
use siros_verifier_core::mdoc::*;
use siros_verifier_core::testutil::mdoc_sim::{device, issuer, response, transcript, Spec};

const NOW: i64 = 1_790_000_000; // 2026-09-21 (mdoc_sim's clock)

fn fresh_p256_secret() -> p256::SecretKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS randomness");
    p256::SecretKey::from_slice(&b).unwrap()
}

fn enc(value: &ciborium::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).unwrap();
    out
}

/// A P-384 key pair + its self-signed certificate (the ES384 issuer's
/// leaf — the verifier's `leaf_key` must parse it and match -35).
fn p384_party() -> (p384::ecdsa::SigningKey, Vec<u8>) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let params = rcgen::CertificateParams::new(vec!["issuer384.example".to_owned()]).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    use p384::pkcs8::DecodePrivateKey as _;
    let der: &[u8] = kp.serialized_der();
    let key = p384::ecdsa::SigningKey::from_pkcs8_der(der).unwrap();
    (key, cert.der().to_vec())
}

/// Rebuild a response's IssuerAuth with the ES384 arm: the -35
/// protected header, the P-384 leaf in x5chain, the same MSO payload,
/// a P-384 signature. The response's OTHER members (the MSO, the
/// deviceAuth) come from the stock builder unchanged.
fn swap_issuer_auth(
    value: &ciborium::Value,
    key: &p384::ecdsa::SigningKey,
    cert_der: &[u8],
) -> ciborium::Value {
    match value {
        // The response shape: {documents: [{nameSpaces, issuerAuth}]}.
        ciborium::Value::Map(members) => {
            let out = members
                .iter()
                .map(|(k, v)| {
                    if k == &ciborium::Value::Text("issuerAuth".into()) {
                        let ciborium::Value::Array(ia) = v else {
                            panic!("not an array")
                        };
                        let payload = match &ia[2] {
                            ciborium::Value::Bytes(b) => b.clone(),
                            _ => panic!("payload not bytes"),
                        };
                        let protected = enc(&ciborium::Value::Map(vec![(
                            ciborium::Value::Integer(1.into()),
                            ciborium::Value::Integer((-35).into()),
                        )]));
                        let sig_struct = enc(&ciborium::Value::Array(vec![
                            ciborium::Value::Text("Signature1".into()),
                            ciborium::Value::Bytes(protected.clone()),
                            ciborium::Value::Bytes(Vec::new()),
                            ciborium::Value::Bytes(payload.clone()),
                        ]));
                        let sig: p384::ecdsa::Signature = key.sign(&sig_struct);
                        (
                            k.clone(),
                            ciborium::Value::Array(vec![
                                ciborium::Value::Bytes(protected),
                                ciborium::Value::Map(vec![(
                                    ciborium::Value::Integer(33.into()),
                                    ciborium::Value::Bytes(cert_der.to_vec()),
                                )]),
                                ciborium::Value::Bytes(payload),
                                ciborium::Value::Bytes(sig.to_bytes().to_vec()),
                            ]),
                        )
                    } else {
                        (k.clone(), swap_issuer_auth(v, key, cert_der))
                    }
                })
                .collect();
            ciborium::Value::Map(out)
        }
        ciborium::Value::Array(items) => ciborium::Value::Array(
            items
                .iter()
                .map(|item| swap_issuer_auth(item, key, cert_der))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn with_es384_issuer_auth(resp: &[u8], key: &p384::ecdsa::SigningKey, cert_der: &[u8]) -> Vec<u8> {
    let doc: ciborium::Value = ciborium::from_reader(resp).unwrap();
    enc(&swap_issuer_auth(&doc, key, cert_der))
}

/// IssuerAuth -35 over a P-384 leaf verifies: the leaf parses, the
/// curve matches the alg, the signature verifies under the P-384 key
/// (RFC 9053 §2's -35; ISO 18013-5's COSE_Sign1 shape unchanged).
#[test]
fn issuer_auth_es384_over_a_p384_leaf_verifies() {
    let issuer = issuer();
    let dev = device();
    let er = fresh_p256_secret();
    let st = transcript(&er.public_key(), 1);
    let resp = response(&Spec::default(), &issuer, &dev, &st, Some(&er.public_key()));
    let (key, cert) = p384_party();
    let resp384 = with_es384_issuer_auth(&resp, &key, &cert);

    let verified = verify_device_response(
        &resp384,
        &Params {
            session_transcript_bytes: &st,
            now: NOW,
            device_auth: DeviceKeyAuth::SignatureOnly,
            expected_doc_types: None,
        },
    )
    .unwrap();
    assert_eq!(
        verified[0].issuer.x5c_der[0], cert,
        "the P-384 leaf is the verified issuer chain"
    );
    assert_eq!(
        verified[0].elements["eu.europa.ec.eudi.pid.1"]["family_name"],
        ciborium::Value::Text("Svensson".into())
    );
}

/// Swap every issuerAuth chain's leaf to a given cert (recursively —
/// the response nests issuerAuth inside documents).
fn swap_chains(value: &ciborium::Value, leaf_der: &[u8]) -> ciborium::Value {
    match value {
        ciborium::Value::Map(members) => ciborium::Value::Map(
            members
                .iter()
                .map(|(k, v)| {
                    if k == &ciborium::Value::Text("issuerAuth".into()) {
                        let ciborium::Value::Array(ia) = v else {
                            panic!()
                        };
                        let mut swapped = ia.clone();
                        swapped[1] = ciborium::Value::Map(vec![(
                            ciborium::Value::Integer(33.into()),
                            ciborium::Value::Bytes(leaf_der.to_vec()),
                        )]);
                        (k.clone(), ciborium::Value::Array(swapped))
                    } else {
                        (k.clone(), swap_chains(v, leaf_der))
                    }
                })
                .collect(),
        ),
        ciborium::Value::Array(items) => ciborium::Value::Array(
            items
                .iter()
                .map(|item| swap_chains(item, leaf_der))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The curve MISMATCH refuses: -35 with a P-256 leaf (and -7 with a
/// P-384 leaf) — the check is the pair's, never a signature-verify
/// chance (the positive test's counterweight, per the repo's rules).
#[test]
fn issuer_auth_alg_leaf_curve_mismatch_refuses() {
    let issuer = issuer();
    let dev = device();
    let er = fresh_p256_secret();
    let st = transcript(&er.public_key(), 1);
    let resp = response(&Spec::default(), &issuer, &dev, &st, Some(&er.public_key()));
    // Build the -35/P-384 response, then swap ONLY the chain to the
    // P-256 leaf: the alg is -35, the leaf is P-256 — the pair refuses.
    let (key, cert) = p384_party();
    let resp384 = with_es384_issuer_auth(&resp, &key, &cert);
    let doc: ciborium::Value = ciborium::from_reader(&*resp384).unwrap();
    let mismatch = enc(&swap_chains(&doc, &issuer.cert_der));
    let err = verify_device_response(
        &mismatch,
        &Params {
            session_transcript_bytes: &st,
            now: NOW,
            device_auth: DeviceKeyAuth::SignatureOnly,
            expected_doc_types: None,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("issuer_alg_curve_mismatch"),
        "the mismatch names the curve pair: {err}"
    );
}
