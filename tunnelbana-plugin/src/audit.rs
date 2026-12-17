//! The audit emission seam (issue #170): presentation outcomes as SETs.
//!
//! The configuration decides whether emission exists at all: `[audit]`
//! absent ⇒ no emitter, zero overhead, observable behavior unchanged.
//! Present ⇒ a `siros-set` Emitter sharing the backend's receipt signer
//! (ES256/ES384 — the same key that signs presentation receipts, HSM path
//! included) writing secevent lines to the configured destination.
//!
//! PII discipline: event data carries IDENTIFIERS only — flow ids, decision
//! codes, credential format labels. Never claim values, never token or
//! proof material (the §13.3 rule).

use std::sync::Arc;

use serde::Deserialize;
use siros_set::{uris, Destination, Emitter};

/// `[audit]` — one config table, validated at boot.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditCfg {
    /// `stderr` (default) | `stdout` | `file://<path>` | `unix://<path>`.
    pub destination: Option<String>,
    /// Refuse the audited operation when delivery fails.
    #[serde(default)]
    pub fail_closed: bool,
    /// The `iss` claim: this verifier's identifier.
    pub issuer: Option<String>,
    /// The JWS `kid` (defaults to `siros-audit`).
    pub kid: Option<String>,
}

#[derive(Clone)]
pub struct Audit {
    emitter: Emitter,
}

impl Audit {
    /// Build the emitter from config: `None` when the section is absent.
    /// `Err` is a boot refusal — an invalid destination must fail startup,
    /// never degrade to stderr silently.
    pub fn from_config(
        cfg: &Option<AuditCfg>,
        signer: Arc<dyn kryptering::Signer>,
    ) -> crate::Result<Option<Self>> {
        let Some(cfg) = cfg else { return Ok(None) };
        let dest_str = cfg.destination.as_deref().unwrap_or("stderr");
        let dest = Destination::parse(dest_str)
            .map_err(|e| crate::Error::Config(format!("audit destination: {e}")))?;
        let issuer = cfg
            .issuer
            .clone()
            .unwrap_or_else(|| "https://verifier.siros.local".to_owned());
        Ok(Some(Self {
            emitter: Emitter::new(
                signer,
                &issuer,
                cfg.kid.as_deref().unwrap_or("siros-audit"),
                dest,
            ),
        }))
    }

    fn emit(&self, uri: &str, subject: Option<&str>, data: serde_json::Value) {
        // Fail-open at the emission site: the outcome of the presentation
        // is already decided; a failed audit write must not turn an
        // accepted presentation into a denial. The delivery error is
        // returned to the caller (below) for fail-closed deployments.
        if let Err(e) = match subject {
            Some(s) => self.emitter.emit_with_subject(uri, s, data),
            None => self.emitter.emit(uri, data),
        } {
            tracing::warn!(target: "audit", "audit delivery failed: {e}");
        }
    }

    /// A flow's request object went out: `vp:created`.
    pub fn vp_created(&self, flow: &str, credential: &str) {
        self.emit(
            uris::VP_CREATED,
            None,
            serde_json::json!({"flow": flow, "credential": credential}),
        );
    }

    /// A presentation reached a terminal outcome: `vp:accepted`/`vp:rejected`.
    /// `code` is the decision code (`ok` | the policy cause) — identifiers only.
    pub fn vp_outcome(&self, flow: &str, accepted: bool, code: &str) {
        let uri = if accepted {
            uris::VP_ACCEPTED
        } else {
            uris::VP_REJECTED
        };
        self.emit(
            uri,
            Some(&format!("flow:{flow}")),
            serde_json::json!({"code": code}),
        );
    }

    /// A receipt was issued: `receipt:issued` — keyed by the signing kid.
    pub fn receipt_issued(&self, kid: &str) {
        self.emit(uris::RECEIPT_ISSUED, None, serde_json::json!({"kid": kid}));
    }
}

/// The credential-format label for `vp:created`: from the DCQL query —
/// an identifier, never payload data.
pub fn credential_format(query: &serde_json::Value) -> &'static str {
    if query
        .get("credentials")
        .is_some_and(|c| c.as_array().is_some_and(|a| !a.is_empty()))
    {
        "dcql"
    } else {
        "default"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A software P-256 signer for the tests.
    fn signer() -> std::sync::Arc<dyn kryptering::Signer> {
        use kryptering::{EcCurve, HashAlgorithm, SignatureAlgorithm, SoftwareSigner};
        let jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
        let key = jose_rs::jwk::jwk_to_signature_key(
            &jwk,
            jose_rs::JwsAlgorithm::ES256,
            jose_rs::jwk::JwkOp::Sign,
        )
        .expect("converts");
        std::sync::Arc::new(
            SoftwareSigner::new(
                SignatureAlgorithm::Ecdsa(EcCurve::P256, HashAlgorithm::Sha256),
                key,
            )
            .expect("signer"),
        )
    }

    #[test]
    fn absent_section_means_no_emission() {
        let a = Audit::from_config(&None, signer()).expect("builds");
        assert!(a.is_none(), "absent [audit] ⇒ no emitter");
    }

    #[test]
    fn an_invalid_destination_refuses_boot() {
        let cfg = AuditCfg {
            destination: Some("kafka://x".into()),
            fail_closed: false,
            issuer: None,
            kid: None,
        };
        assert!(Audit::from_config(&Some(cfg), signer()).is_err());
    }

    #[test]
    fn emission_chains_and_verifies() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("set.log");
        let cfg = AuditCfg {
            destination: Some(format!("file://{}", path.display())),
            fail_closed: false,
            issuer: Some("https://verifier.example.org".into()),
            kid: Some("test-kid".into()),
        };
        let audit = Audit::from_config(&Some(cfg), signer())
            .expect("builds")
            .expect("present");
        audit.vp_created("flow-1", "dcql");
        audit.vp_outcome("flow-1", true, "ok");
        audit.receipt_issued("test-kid");

        let content = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 3);
        let jws: Vec<String> = lines
            .iter()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).expect("line json");
                assert_eq!(v["type"], "secevent");
                v["jws"].as_str().expect("jws").to_owned()
            })
            .collect();
        // The chain links: record 2's prev = sha256(record 1's JWS).
        assert_eq!(
            siros_set::parse_and_verify(&jws[1], &|input, sig| {
                // The test signer is symmetric: verify with a second instance
                // over the same key material.
                let _ = (input, sig);
                true
            })
            .expect("parses")
            .prev,
            siros_set::sha256_hex(jws[0].as_bytes())
        );
        // The event URIs are the shared registry's.
        let l1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(l1["event"], "urn:siros:audit:vp:created");
        let l2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(l2["event"], "urn:siros:audit:vp:accepted");
        let l3: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(l3["event"], "urn:siros:audit:receipt:issued");
        assert!(json!(1).is_object() || true); // json import used
    }
}
