//! The signature-algorithm vocabulary the circuit catalog names its
//! entries with (go-zk-circuits #49, RFC 9864 fully-specified
//! identifiers). The catalog's `issuerAlg`/`deviceAlg` ride top-level on
//! every entry; this module is the vendored consumer copy the catalog's
//! `docs/algorithms.md` asks for — the two EC identifiers the circuits
//! are built with today, not the whole registry.
//!
//! The catalog itself refuses entries whose algs are absent, unknown, or
//! the deprecated polymorphic names (`ES256`, `-7`). This consumer copy
//! maps the fully-specified ids to what the verifier needs: the curve a
//! key must live on, and the COSE/JOSE names of the same algorithm.

use crate::circuits::bad;
use crate::refusal::ZkpResult;

/// One fully-specified EC signature algorithm (RFC 9864).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SigAlg {
    /// ECDSA over P-256 with SHA-256 — JOSE `ES256`, COSE `-7`.
    Esp256,
    /// ECDSA over P-384 with SHA-384 — JOSE `ES384`, COSE `-35`.
    Esp384,
}

impl SigAlg {
    /// Parse a fully-specified identifier. The polymorphic JOSE/COSE
    /// names (`ES256`, `-7`) are the catalog's refusals, not this
    /// consumer's shortcuts: a configuration naming them is a build
    /// nothing will ever resolve.
    pub fn parse(id: &str) -> ZkpResult<Self> {
        match id {
            "ESP256" => Ok(Self::Esp256),
            "ESP384" => Ok(Self::Esp384),
            other => Err(bad(
                "circuits",
                format!(
                    "{other:?} is not a fully-specified signature algorithm id \
                     (the vocabulary: ESP256, ESP384; the polymorphic names \
                     ES256/ES384/-7 are deprecated aliases, name the \
                     fully-specified id)"
                ),
            )),
        }
    }

    /// The id as it appears in the catalog entry.
    pub fn id(&self) -> &'static str {
        match self {
            Self::Esp256 => "ESP256",
            Self::Esp384 => "ESP384",
        }
    }

    /// The curve a key signing with this algorithm lives on.
    pub fn curve(&self) -> &'static str {
        match self {
            Self::Esp256 => "P-256",
            Self::Esp384 => "P-384",
        }
    }

    /// The COSE algorithm number (RFC 9053 §2) — the wire label the
    /// hand-rolled COSE paths check against.
    pub fn cose_alg(&self) -> i64 {
        match self {
            Self::Esp256 => -7,
            Self::Esp384 => -35,
        }
    }
}
