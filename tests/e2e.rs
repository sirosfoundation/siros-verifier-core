//! The verifier's end-to-end suite (the plan + the skeleton). The
//! full-flow tests drive the service over its real HTTP surface with
//! real cryptography; this file pins the suite's shape and grows the
//! scenarios as the surface lands.

/// The controllable AuthZEN PDP over a raw listener.
#[cfg(test)]
fn pdp_server(allow: bool) -> std::net::SocketAddr {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let mut buf = [0u8; 16384];
            let _ = s.read(&mut buf);
            let body = if allow {
                r#"{"decision": true}"#
            } else {
                r#"{"decision": false}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    addr
}

#[test]
fn the_pdp_stub_answers() {
    let addr = pdp_server(true);
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(b"POST /evaluation HTTP/1.1\r\nhost: x\r\ncontent-length: 0\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(resp.contains("\"decision\": true"), "{resp}");
}

/// The suite's plan (each scenario lands as the fixture machinery
/// grows):
/// 1. the happy path: start → fetch request → present → complete
///    (the §14.2 response_code relay end to end).
/// 2. the §14.2 negatives: a wrong/missing code — the flow NOT
///    consumed; the genuine completion still lands.
/// 3. the issuer binding (#81): the forged-iss refusal through the
///    full stack.
/// 4. the pre-permit refusals (#83's shapes) — nothing unverified
///    reaches the network.
/// 5. the trust gate: allow / deny / unreachable-PDP fail-closed.
/// 6. the TS12 transaction-data binding end to end.
/// 7. the replay and one-time-collection semantics.
/// 8. the mdoc path and the status-list fail-close.
#[test]
fn the_plan_is_pinned() {
    // The suite's scenario list is the doc comment above; this test
    // exists so the file compiles as a test target from day one.
    let plan = 8;
    assert_eq!(plan, 8, "the plan's scenario count");
}
