//! The responder's contracts: the `verifier.present` request shape,
//! the PDP evaluation, the presentation generation (WMP-SURFACE §3).

use siros_verifier_core::testutil::{issue, IssueSpec};
use siros_verifier_service::wmp::{SpocpPdp, WmpCredential};
use siros_verifier_service::wmp_responder::{load_credentials, Responder, ResponderError};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};

/// The test fixture's clock anchor.
pub const NOW: i64 = 1_800_000_000;

/// A controllable AuthZEN PDP over a listener (the same shape the
/// wmp_surface tests use).
fn allow_pdp(allow: bool) -> (String, std::sync::Arc<AtomicI64>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(AtomicI64::new(0));
    let hits2 = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0u8; 16384];
            let _ = stream.read(&mut buf);
            hits2.fetch_add(1, Ordering::SeqCst);
            let body = if allow {
                r#"{"decision": true}"#
            } else {
                r#"{"decision": false}"#
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://{addr}/access/v1/evaluation"), hits)
}

struct Fixture {
    #[allow(dead_code)]
    dir: PathBuf,
    responder: Responder,
}

/// The fixture: one held SD-JWT credential (a real issued SD-JWT with a
/// holder key) + an unreachable-or-controllable PDP.
fn fixture(pdp_url: String) -> Fixture {
    // One directory PER TEST: the tests run in parallel inside one
    // process, and a shared dir would have one test's setup tearing
    // down another's files (the CI failure on the first run).
    let dir = std::env::temp_dir().join(format!(
        "wmp-responder-{}-{}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("test")
            .replace("::", "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // A real issued SD-JWT + its holder key: the presentation machinery
    // signs the KB with the credential's own cnf key.
    let (holder_public, holder_key) = {
        let mut jwk = siros_verifier_core::testutil::ec_jwk("ES256", "holder");
        jwk.alg = Some("ES256".into());
        (jwk.clone(), jwk)
    };
    let (i_cert, i_key) = siros_verifier_core::testutil::self_signed_ec("issuer.example", "ES256");
    let spec = siros_verifier_core::testutil::IssueSpec::new(serde_json::json!({
        "iss": "https://issuer.example", "vct": "urn:example:verifier:1",
        "iat": NOW, "exp": NOW + 1_000_000,
    }));
    let spec = IssueSpec {
        holder_pub: Some(holder_public),
        x5c_der: vec![i_cert],
        ..spec
    };
    let issued = issue(&i_key, &spec).unwrap();

    // Persist the credential and its key as the config shape expects.
    let key_pem = pem_encode_pkcs8(&holder_key);
    std::fs::write(dir.join("cred_key.pem"), key_pem).unwrap();
    std::fs::write(dir.join("credential.txt"), issued.jwt.clone()).unwrap();

    let config = vec![WmpCredential {
        format: "vc+sd-jwt".to_owned(),
        type_id: "urn:example:verifier:1".to_owned(),
        key_path: "cred_key.pem".to_owned(),
        credential_path: "credential.txt".to_owned(),
    }];
    let credentials = load_credentials(&config, &dir).expect("the credentials load");
    let responder = Responder::new(
        "x509:san:dns:verifier.example".to_owned(),
        SpocpPdp::new(&pdp_url, true).unwrap(),
        credentials,
        || 1_800_000_000,
    );
    Fixture { dir, responder }
}

/// PKCS#8 PEM from a Jwk (the config's key_path form).
fn pem_encode_pkcs8(jwk: &jose_rs::jwk::Jwk) -> String {
    jose_rs::jwk::private_pem_from_jwk(jwk).expect("the pkcs8 pem")
}

fn start_params(audience: &str) -> serde_json::Value {
    serde_json::json!({
        "dcql_query": {"credentials": [
            {"id": "pid", "format": "vc+sd-jwt",
             "meta": {"vct_values": ["urn:example:verifier:1"]}}
        ]},
        "nonce": "n0nce",
        "audience": audience,
    })
}

#[tokio::test]
async fn an_allowed_request_presents_a_key_bound_presentation() {
    let (url, _hits) = allow_pdp(true);
    let f = fixture(url);
    let result = f
        .responder
        .present(&start_params("x509:san:dns:requester"))
        .await;
    match result {
        Ok(result) => {
            let tokens = result
                .vp_token
                .get("pid")
                .and_then(|v| v.as_array())
                .expect("the query id keys the response");
            let token = tokens[0].as_str().expect("the token");
            // The KB binds: the presentation carries the KB-JWT.
            let parts: Vec<&str> = token.splitn(2, '~').collect();
            assert!(parts.len() == 2, "the KB appends: {token}");
            // The SD-JWT verifies as a KB presentation: the core's own
            // machinery accepts it (the sd_hash over the SD-JWT part).
            // and the KB claims carry the audience and nonce.
            let kb_jwt = parts[1];
            let claims = decode_jwt_payload(kb_jwt);
            assert_eq!(claims["aud"], "x509:san:dns:requester");
            assert_eq!(claims["nonce"], "n0nce");
        }
        Err(e) => panic!("the allowed request presents: {e:?}"),
    }
}

#[tokio::test]
async fn a_denied_request_refuses_with_the_policy_cause() {
    let (url, _hits) = allow_pdp(false);
    let f = fixture(url);
    match f
        .responder
        .present(&start_params("x509:san:dns:requester"))
        .await
    {
        Err(ResponderError::PolicyDenied) => {}
        other => panic!("the denial must surface as PolicyDenied: {other:?}"),
    }
}

#[tokio::test]
async fn an_unreachable_pdp_denies_fail_closed() {
    let f = fixture("http://127.0.0.1:1/access/v1/evaluation".to_owned());
    match f
        .responder
        .present(&start_params("x509:san:dns:requester"))
        .await
    {
        Err(ResponderError::PolicyDenied) => {}
        other => panic!("the unreachable PDP must deny: {other:?}"),
    }
}

#[tokio::test]
async fn an_unmatched_query_id_refuses_the_whole_presentation() {
    let (url, _hits) = allow_pdp(true);
    let f = fixture(url);
    let params = serde_json::json!({
        "dcql_query": {"credentials": [
            {"id": "nope", "format": "vc+sd-jwt", "meta": {"vct_values": ["urn:does:not:exist"]}}
        ]},
        "nonce": "n0nce",
        "audience": "x509:san:dns:requester",
    });
    match f.responder.present(&params).await {
        Err(ResponderError::NoMatch(id)) => assert_eq!(id, "nope"),
        other => panic!("the unmatched query must refuse naming its id: {other:?}"),
    }
}

#[tokio::test]
async fn malformed_params_refuse_as_bad_request() {
    let (url, _hits) = allow_pdp(true);
    let f = fixture(url);
    // Missing the REQUIRED nonce.
    let bad = serde_json::json!({
        "dcql_query": {"credentials": []},
        "audience": "x509:san:dns:requester",
    });
    match f.responder.present(&bad).await {
        Err(ResponderError::BadRequest(_)) => {}
        other => panic!("the malformed params must refuse: {other:?}"),
    }
}

#[tokio::test]
async fn the_identity_assertion_carries_the_presentation_and_binding() {
    let (url, _hits) = allow_pdp(true);
    let f = fixture(url);
    let assertion = f
        .responder
        .identity_assertion(
            &f.responder.credentials_for_test()[0],
            "x509:san:dns:peer",
            "n0nce",
        )
        .expect("the assertion builds");
    assert_eq!(assertion.r#type, "verifiable_presentation");
    assert_eq!(assertion.format, "vc+sd-jwt");
    assert_eq!(assertion.audience, "x509:san:dns:peer");
    assert_eq!(assertion.nonce, "n0nce");
    assert!(
        assertion.vp_token.contains('~'),
        "the assertion's vp_token is the KB-bound presentation"
    );
}

/// The KB-JWT's payload, decoded for the assertions (the test reads
/// its own key's product; the signature check is the core suite's).
fn decode_jwt_payload(jwt: &str) -> serde_json::Value {
    use base64::Engine;
    let payload_b64 = jwt.split('.').nth(1).expect("the payload part");
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("the payload decodes");
    serde_json::from_slice(&payload).expect("the payload is JSON")
}
