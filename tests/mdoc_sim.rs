//! mdoc verification against a simulated issuer and holder (deviceSignature and negative cases).
use ciborium::Value as C;
use p256::elliptic_curve::Generate;
use p256::SecretKey;
use siros_verifier_core::mdoc::*;
use siros_verifier_core::testutil::mdoc_sim::*;

const NOW: i64 = 1_790_000_000; // 2026-09-21

struct Fx {
    issuer: Party,
    device: SecretKey,
    er: SecretKey,
    st: Vec<u8>,
}
fn fx() -> Fx {
    let er = SecretKey::generate();
    let st = transcript(&er.public_key(), 1);
    Fx {
        issuer: issuer(),
        device: device(),
        er,
        st,
    }
}
fn verify(f: &Fx, resp: &[u8], mac: bool) -> Result<Vec<MdocVerified>, String> {
    verify_device_response(
        resp,
        &Params {
            session_transcript_bytes: &f.st,
            now: NOW,
            device_auth: if mac {
                DeviceKeyAuth::Mac { ereader: &f.er }
            } else {
                DeviceKeyAuth::SignatureOnly
            },
            expected_doc_types: None,
        },
    )
    .map_err(|e| e.to_string())
}
fn build(f: &Fx, spec: &Spec) -> Vec<u8> {
    response(spec, &f.issuer, &f.device, &f.st, Some(&f.er.public_key()))
}
fn rejects(spec: Spec, want: &str) {
    let f = fx();
    let mac = spec.use_mac;
    let r = verify(&f, &build(&f, &spec), mac);
    match r {
        Err(e) => assert!(e.contains(want), "wanted {want:?}, got {e:?}"),
        Ok(_) => panic!("accepted, wanted {want:?}"),
    }
}

#[test]
fn signature_and_mac_paths_both_verify() {
    let f = fx();
    for mac in [false, true] {
        let r = verify(
            &f,
            &build(
                &f,
                &Spec {
                    use_mac: mac,
                    ..Default::default()
                },
            ),
            mac,
        )
        .unwrap();
        assert_eq!(
            r[0].elements["eu.europa.ec.eudi.pid.1"]["family_name"],
            C::Text("Svensson".into())
        );
        assert_eq!(r[0].issuer.x5c_der[0], f.issuer.cert_der);
    }
}

#[test]
fn sha384_digests_work() {
    let f = fx();
    let s = Spec {
        digest_alg: "SHA-384".into(),
        ..Default::default()
    };
    verify(&f, &build(&f, &s), false).unwrap();
}

#[test]
fn rejects_wrong_element_digest() {
    rejects(
        Spec {
            bad_digest_for: Some(1),
            ..Default::default()
        },
        "element_digest",
    );
}
#[test]
fn rejects_element_without_digest() {
    rejects(
        Spec {
            omit_digest_for: Some(0),
            ..Default::default()
        },
        "digest_id_not_in_mso",
    );
}
#[test]
fn rejects_duplicate_digest_ids() {
    rejects(
        Spec {
            duplicate_digest_id: true,
            ..Default::default()
        },
        "duplicate_digest_id",
    );
}
#[test]
fn rejects_short_salt() {
    rejects(
        Spec {
            random_len: 15,
            ..Default::default()
        },
        "salt_too_short",
    );
}
#[test]
fn rejects_doc_type_mismatch_between_document_and_mso() {
    rejects(
        Spec {
            mso_doc_type: "org.iso.18013.5.1.mDL".into(),
            ..Default::default()
        },
        "doc_type_mismatch",
    );
}
#[test]
fn rejects_unknown_digest_algorithm() {
    rejects(
        Spec {
            digest_alg: "SHA-1".into(),
            ..Default::default()
        },
        "digest_algorithm",
    );
}
#[test]
fn rejects_unknown_root_member_and_bad_status() {
    rejects(
        Spec {
            extra_root_member: true,
            ..Default::default()
        },
        "unknown_member_extra",
    );
    rejects(
        Spec {
            status: 10,
            ..Default::default()
        },
        "response_status_not_ok",
    );
}
#[test]
fn rejects_expired_and_not_yet_valid() {
    rejects(
        Spec {
            valid_until: "2026-06-01T00:00:00Z".into(),
            ..Default::default()
        },
        "expired",
    );
    rejects(
        Spec {
            valid_from: "2027-01-01T00:00:00Z".into(),
            valid_until: "2028-01-01T00:00:00Z".into(),
            ..Default::default()
        },
        "not_yet_valid",
    );
}
#[test]
fn rejects_malformed_dates() {
    rejects(
        Spec {
            valid_until: "2027-01-01T00:00:00.5Z".into(),
            ..Default::default()
        },
        "tdate_format",
    );
    rejects(
        Spec {
            valid_until: "2027-13-01T00:00:00Z".into(),
            ..Default::default()
        },
        "tdate_range",
    );
}

#[test]
fn signature_from_a_different_device_key_is_rejected() {
    let f = fx();
    let other = device();
    // MSO names f.device; the response is signed by `other`
    let good = build(&f, &Spec::default());
    let forged = {
        let g = Fx {
            issuer: Party {
                sk: f.issuer.sk.clone(),
                cert_der: f.issuer.cert_der.clone(),
            },
            device: other,
            er: f.er.clone(),
            st: f.st.clone(),
        };
        build(&g, &Spec::default())
    };
    verify(&f, &good, false).unwrap();
    // forged has an MSO naming `other` and is signed by it, but the issuer is the same: it verifies by itself...
    assert!(verify(&f, &forged, false).is_ok());
    // ...so splice: take the genuine issuerSigned and the forged deviceSigned.
    let (a, b): (C, C) = (
        ciborium::from_reader(&good[..]).unwrap(),
        ciborium::from_reader(&forged[..]).unwrap(),
    );
    let splice = |a: &C, b: &C| -> Vec<u8> {
        let (C::Map(ra), C::Map(rb)) = (a, b) else {
            panic!()
        };
        let docs = |m: &Vec<(C, C)>| -> Vec<(C, C)> {
            let C::Array(d) = &m
                .iter()
                .find(|(k, _)| *k == C::Text("documents".into()))
                .unwrap()
                .1
            else {
                panic!()
            };
            let C::Map(d) = &d[0] else { panic!() };
            d.clone()
        };
        let (da, db) = (docs(ra), docs(rb));
        let pick = |m: &Vec<(C, C)>, k: &str| {
            m.iter()
                .find(|(x, _)| *x == C::Text(k.into()))
                .unwrap()
                .clone()
        };
        let doc = C::Map(vec![
            pick(&da, "docType"),
            pick(&da, "issuerSigned"),
            pick(&db, "deviceSigned"),
        ]);
        enc(&C::Map(vec![
            (C::Text("version".into()), C::Text("1.0".into())),
            (C::Text("documents".into()), C::Array(vec![doc])),
            (C::Text("status".into()), C::Integer(0.into())),
        ]))
    };
    let e = verify(&f, &splice(&a, &b), false).unwrap_err();
    assert!(e.contains("cose_signature"), "{e}");
}

#[test]
fn response_for_another_session_is_rejected() {
    let f = fx();
    let resp = build(&f, &Spec::default());
    let other = Fx {
        st: transcript(&f.er.public_key(), 2),
        ..fx_like(&f)
    };
    let e = verify(&other, &resp, false).unwrap_err();
    assert!(e.contains("cose_signature"), "{e}");
}
fn fx_like(f: &Fx) -> Fx {
    Fx {
        issuer: Party {
            sk: f.issuer.sk.clone(),
            cert_der: f.issuer.cert_der.clone(),
        },
        device: f.device.clone(),
        er: f.er.clone(),
        st: f.st.clone(),
    }
}

#[test]
fn signature_only_mode_rejects_mac_and_vice_versa() {
    let f = fx();
    let mac = build(
        &f,
        &Spec {
            use_mac: true,
            ..Default::default()
        },
    );
    assert!(verify(&f, &mac, false)
        .unwrap_err()
        .contains("device_mac_not_accepted"));
    let sig = build(&f, &Spec::default());
    // a MAC-accepting verifier still takes a signature
    verify(&f, &sig, true).unwrap();
}

#[test]
fn rejects_a_non_ecdsa_issuer_alg() {
    // An alg label outside the ECDSA pair (e.g. EdDSA's -8) must refuse
    // at the alg gate — not fall through to a signature check.
    rejects(
        Spec {
            issuer_alg: -8,
            ..Default::default()
        },
        "issuer_alg_not_ecdsa",
    );
}

#[test]
fn rejects_issuer_alg_curve_mismatch() {
    // A -35 (ES384) alg label over a P-256 key's ES256 signature: the
    // alg/curve cross-check refuses the mismatch (ES384 is valid — with
    // a P-384 key).
    rejects(
        Spec {
            issuer_alg: -35,
            ..Default::default()
        },
        "cose_alg_curve_mismatch",
    );
}
#[test]
fn rejects_too_many_documents() {
    rejects(
        Spec {
            doc_count: 9,
            ..Default::default()
        },
        "document_count",
    );
}
#[test]
fn rejects_duplicate_map_keys() {
    rejects(
        Spec {
            duplicate_status: true,
            ..Default::default()
        },
        "duplicate_map_key",
    );
}
#[test]
fn rejects_device_key_with_private_part() {
    rejects(
        Spec {
            device_key_private: true,
            ..Default::default()
        },
        "cose_key_has_private_part",
    );
}
#[test]
fn rejects_more_than_the_item_limit() {
    let elements = (0..1001)
        .map(|n| ("ns".to_string(), format!("e{n}"), C::Bool(true)))
        .collect();
    rejects(
        Spec {
            elements,
            ..Default::default()
        },
        "too_many_items",
    );
}
#[test]
fn rejects_trailing_bytes() {
    let f = fx();
    let mut r = build(&f, &Spec::default());
    r.push(0);
    assert!(verify(&f, &r, false)
        .unwrap_err()
        .contains("cbor_trailing_bytes"));
}

#[test]
fn mdoc_trust_query_has_gotrusts_shape() {
    let f = fx();
    let r = verify(&f, &build(&f, &Spec::default()), false).unwrap();
    let q = siros_verifier_core::trust::TrustQuery::for_mdoc_issuer(
        &r[0].issuer,
        "pid-provider",
        &r[0].doc_type,
    )
    .to_authzen();
    assert_eq!(q["resource"]["type"], "x5c");
    assert_eq!(q["resource"]["id"], q["subject"]["id"]);
    assert_eq!(q["subject"]["id"], "https://issuer.example");
    assert_eq!(q["resource"]["key"].as_array().unwrap().len(), 1);
    assert_eq!(
        q["action"]["parameters"]["credential_types"][0],
        "eu.europa.ec.eudi.pid.1"
    );
}

#[test]
fn role_derived_action_mode_matches_gotrust_309() {
    // The mdoc arm of the #309 contract: the doctype routes via
    // credential_types while ONE role-derived action name is sent.
    let f = fx();
    let r = verify(&f, &build(&f, &Spec::default()), false).unwrap();
    let v = siros_verifier_core::oid4vp::VerifiedCredential::Mdoc(Box::new(
        r.into_iter().next().unwrap(),
    ));
    let q = v
        .trust_query("pid-provider", "mdoc-issuer", Some("credential-issuer"))
        .expect("query builds")
        .to_authzen();
    assert_eq!(q["action"]["name"], "credential-issuer");
    assert_eq!(
        q["action"]["parameters"]["credential_types"],
        serde_json::json!(["eu.europa.ec.eudi.pid.1"])
    );
}

#[test]
fn non_ascii_date_is_a_format_error_not_a_slicing_panic() {
    rejects(
        Spec {
            valid_until: "2027-01-01T00:00:\u{e9}Z".into(),
            ..Default::default()
        },
        "tdate_format",
    );
}

// ---- the MSO-level Token Status List reference (issue #160) -----------------------

#[test]
fn an_mso_status_reference_is_parsed_and_carried() {
    // The German guidelines' V-19/V-20: the MSO's status.status_list
    // member ({uri, idx}) is the Token Status List reference — the same
    // shape the SD-JWT path parses. The core carries it for the
    // caller's revocation check; the plugin's status pipeline fetches
    // the token and evaluates the bit at idx (fail closed).
    let f = fx();
    let spec = Spec {
        mso_status: Some((5, "https://status.example/sl".into())),
        ..Default::default()
    };
    let r = verify(&f, &build(&f, &spec), spec.use_mac).unwrap();
    assert_eq!(r.len(), 1);
    let status = r[0].status.clone().expect("the reference is carried");
    assert_eq!(status.idx, 5);
    assert_eq!(status.uri, "https://status.example/sl");
}

#[test]
fn an_mso_without_status_carries_none() {
    let f = fx();
    let r = verify(&f, &build(&f, &Spec::default()), false).unwrap();
    assert!(r[0].status.is_none(), "no status member, no reference");
}

#[test]
fn a_malformed_mso_status_uri_refuses() {
    // The #82 finding's posture holds: a status member that is not the
    // Token Status List shape still refuses — malformed is not absent.
    rejects(
        Spec {
            mso_status: Some((5, "not a uri".into())),
            ..Default::default()
        },
        "mso_status_uri_invalid",
    );
}

#[test]
fn a_status_free_mso_still_verifies() {
    // The control: the same issuance without the status member passes.
    let f = fx();
    let r = verify(&f, &build(&f, &Spec::default()), false);
    assert!(r.is_ok(), "the status-free mdoc still verifies: {r:?}");
}

#[test]
fn a_non_empty_device_signed_namespaces_refuses() {
    // The German guidelines' V-17 (issue #160's umbrella): the
    // deviceSigned nameSpaces must be an empty map — device-signed
    // data elements are never taken over as PID data, and their
    // presence alongside the PID refuses.
    rejects(
        Spec {
            device_signed_element: true,
            ..Default::default()
        },
        "device_signed_namespaces_not_empty",
    );
}

/// The German guidelines' V-18 (PR #162's finding): `signed` is when the
/// issuer signed the MSO, so an MSO claiming a future signing time is
/// refused — even when `validFrom`/`validUntil` straddle now.
#[test]
fn an_mso_signed_in_the_future_is_refused() {
    rejects(
        Spec {
            signed: "2026-09-21T14:13:21Z".into(), // NOW + 1s
            ..Default::default()
        },
        "signed_in_future",
    );
}

/// The boundary: `signed` exactly at `now` is still the past, so it verifies.
#[test]
fn an_mso_signed_at_this_instant_verifies() {
    let f = fx();
    let resp = build(
        &f,
        &Spec {
            signed: "2026-09-21T14:13:20Z".into(), // == NOW
            ..Default::default()
        },
    );
    verify(&f, &resp, false).expect("signed == now is not the future");
}
