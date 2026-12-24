//! Spike 4: an OpenID4VP verifier as a tunnelbana `Backend`.
//!
//! The verifier core (`siros_verifier_core`) stays protocol-neutral. This crate is the gateway facade: it turns a
//! tunnelbana authentication request into an OpenID4VP request, serves the signed request object to the
//! wallet, accepts the wallet's `direct_post.jwt` response, asks go-trust (through the receipt cache) whether
//! each issuer is trusted, and hands the result back to the proxy as `InternalData`.
//!
//! Wallet traffic arrives out of band (the wallet POSTs to the proxy, not the browser), so flow results live in
//! a server-side [`FlowStore`]. The browser only holds an opaque flow id in the sealed state cookie.

use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(feature = "http")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

#[cfg(feature = "http")]
use ipnet::{Ipv4Net, Ipv6Net};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;
use siros_verifier_core::oid4vp::{self, RequestConfig};
use siros_verifier_core::receipt::{
    self, Cache, IssuePolicy, Lookup, PdpAnswer, TrustData, Verifier,
};
use siros_verifier_core::session_seal::SessionSealer;
use siros_verifier_core::status_list::{StatusListKeyResolver, StatusListKeySource};
use siros_verifier_core::trust::TrustQuery;
use siros_verifier_zkp::refusal::ZkpError;
use siros_verifier_zkp::verify::{Channel, Exchange, VerifiedPresentation, ZkpVerifier};
use tunnelbana_core::context::Context;
use tunnelbana_core::internal::{AuthenticationInformation, InternalData, SubjectType};
use tunnelbana_core::plugin::{Backend, BackendAction, BuildContext, Registry, Route};

pub mod audit;
pub mod flow;
pub mod ts11;
pub mod ui;
pub use flow::{
    ClaimResult, CollectResult, ConsumeRequestResult, ConsumedRequest, FinishResult, Flow,
    FlowStore, FlowStoreError, MemoryFlowStore, Outcome, StoreResult, TerminalOutcome,
    FLOW_RETENTION_GRACE_SECS, FLOW_SCHEMA_VERSION, FLOW_STORE_WRITE_BOUND_SECS,
};
use tunnelbana_core::{Error, Response, Result};

pub const NS: &str = "VP_BACKEND";

/// The process's presentation counters (the /metrics surface, issue
/// #102's observability gap): global atomics incremented at the
/// presentation pipeline's decision points, rendered as Prometheus
/// text by the service's ops endpoint. Deliberately tiny — the
/// step-split latency stays in the timing drill (a log line per
/// presentation); the counters answer the alerting questions:
/// rate, refusal mix, and saturation.
pub struct PresentationMetrics {
    /// Presentations that delivered a verified result.
    pub delivered: std::sync::atomic::AtomicU64,
    /// Refusals (the stable machine codes are bucketed at read time).
    pub refused: std::sync::atomic::AtomicU64,
    /// The verification permits in flight (gauge up/down at acquire/release).
    pub permits_in_flight: std::sync::atomic::AtomicI64,
    /// The presentations in flight (gauge up/down at claim/finalize).
    pub in_flight: std::sync::atomic::AtomicI64,
}

static METRICS: PresentationMetrics = PresentationMetrics {
    delivered: std::sync::atomic::AtomicU64::new(0),
    refused: std::sync::atomic::AtomicU64::new(0),
    permits_in_flight: std::sync::atomic::AtomicI64::new(0),
    in_flight: std::sync::atomic::AtomicI64::new(0),
};

/// The process's presentation counters (a static singleton; the
/// Prometheus render reads this).
pub fn metrics() -> &'static PresentationMetrics {
    &METRICS
}

pub const FLOW_KEY: &str = "flow_id";

/// Default `acr` when the deployment names no `auth_class_ref` (issue #84):
/// how the result was obtained, so the relying party can refuse the kind it
/// does not want. The §14.2 Response Code binds the direct-post completion to
/// the wallet's answer (the browser it returned), and the DC API session
/// binds its channel by construction.
pub const ACR_LINK_BOUND: &str = "urn:siros:openid4vp:link-bound";
pub const ACR_DC_API: &str = "urn:siros:openid4vp:dc-api";

#[cfg(feature = "http")]
const STATUS_LIST_MAX_BYTES: usize = 64 * 1024;
#[cfg(feature = "http")]
const PDP_MAX_BYTES: usize = 1 << 20;

#[cfg(feature = "http")]
async fn read_response_bounded(
    mut response: reqwest::Response,
    limit: usize,
    refusal: &str,
) -> std::result::Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(refusal.into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        body.len()
            .checked_add(chunk.len())
            .filter(|length| *length <= limit)
            .ok_or_else(|| refusal.to_owned())?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(feature = "http")]
#[derive(Clone)]
struct PublicInternetResolver;

// IANA special-purpose registries, last updated 2025-10-09. A matching
// globally reachable exception precedes its non-global parent. Everything not
// listed is ordinary public address space for this egress policy.
#[cfg(feature = "http")]
const fn v4(ip: [u8; 4], prefix: u8, global: bool) -> (Ipv4Net, bool) {
    (
        Ipv4Net::new_assert(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]), prefix),
        global,
    )
}

#[cfg(feature = "http")]
const fn v6(ip: [u16; 8], prefix: u8, global: bool) -> (Ipv6Net, bool) {
    (
        Ipv6Net::new_assert(
            Ipv6Addr::new(ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]),
            prefix,
        ),
        global,
    )
}

#[cfg(feature = "http")]
const IPV4_SPECIAL: &[(Ipv4Net, bool)] = &[
    v4([192, 0, 0, 9], 32, true),
    v4([192, 0, 0, 10], 32, true),
    v4([0, 0, 0, 0], 8, false),
    v4([10, 0, 0, 0], 8, false),
    v4([100, 64, 0, 0], 10, false),
    v4([127, 0, 0, 0], 8, false),
    v4([169, 254, 0, 0], 16, false),
    v4([172, 16, 0, 0], 12, false),
    v4([192, 0, 0, 0], 24, false),
    v4([192, 0, 2, 0], 24, false),
    v4([192, 88, 99, 0], 24, false),
    v4([192, 168, 0, 0], 16, false),
    v4([198, 18, 0, 0], 15, false),
    v4([198, 51, 100, 0], 24, false),
    v4([203, 0, 113, 0], 24, false),
    v4([224, 0, 0, 0], 4, false),
    v4([240, 0, 0, 0], 4, false),
    v4([255, 255, 255, 255], 32, false),
];

#[cfg(feature = "http")]
const IPV6_SPECIAL: &[(Ipv6Net, bool)] = &[
    v6([0x2001, 1, 0, 0, 0, 0, 0, 1], 128, true),
    v6([0x2001, 1, 0, 0, 0, 0, 0, 2], 128, true),
    v6([0x2001, 1, 0, 0, 0, 0, 0, 3], 128, true),
    v6([0x2001, 3, 0, 0, 0, 0, 0, 0], 32, true),
    v6([0x2001, 4, 0x0112, 0, 0, 0, 0, 0], 48, true),
    v6([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28, true),
    v6([0x2001, 0x30, 0, 0, 0, 0, 0, 0], 28, true),
    v6([0, 0, 0, 0, 0, 0, 0, 1], 128, false),
    v6([0, 0, 0, 0, 0, 0, 0, 0], 128, false),
    v6([0, 0, 0, 0, 0, 0xffff, 0, 0], 96, false),
    v6([0, 0, 0, 0, 0, 0, 0, 0], 96, false),
    v6([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48, false),
    v6([0x100, 0, 0, 0, 0, 0, 0, 0], 64, false),
    v6([0x100, 0, 0, 1, 0, 0, 0, 0], 64, false),
    v6([0x2001, 0, 0, 0, 0, 0, 0, 0], 23, false),
    v6([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32, false),
    v6([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, false),
    v6([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, false),
    v6([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16, false),
    v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7, false),
    v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10, false),
    v6([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10, false),
    v6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8, false),
];

// RFC 6052 §2.1: the Well-Known Prefix carries the destination IPv4
// address in the final 32 bits, so it needs the same egress policy.
#[cfg(feature = "http")]
const NAT64_WKP: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);

#[cfg(feature = "http")]
fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => IPV4_SPECIAL
            .iter()
            .find(|(network, _)| network.contains(&ip))
            .is_none_or(|(_, globally_reachable)| *globally_reachable),
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(mapped));
            }
            if NAT64_WKP.contains(&ip) {
                let octets = ip.octets();
                return is_public_ip(std::net::IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                )));
            }
            IPV6_SPECIAL
                .iter()
                .find(|(network, _)| network.contains(&ip))
                .is_none_or(|(_, globally_reachable)| *globally_reachable)
        }
    }
}

#[cfg(feature = "http")]
impl reqwest::dns::Resolve for PublicInternetResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved = tokio::task::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                (host.as_str(), 0).to_socket_addrs()
            })
            .await
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;
            let addresses: Vec<std::net::SocketAddr> = resolved
                .filter(|address| is_public_ip(address.ip()))
                .collect();
            if addresses.is_empty() {
                return Err("status_list_no_public_address".into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(feature = "http")]
fn status_request_error(error: reqwest::Error) -> String {
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        if cause.to_string().contains("status_list_no_public_address") {
            return "status_list_no_public_address".into();
        }
        source = cause.source();
    }
    error.to_string()
}

// ---- configuration -------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpBackendConfig {
    /// The `[audit]` table (issue #170): SET emission of presentation
    /// outcomes. `None` (section absent) ⇒ no emitter; present ⇒ emission
    /// to the configured destination (`stderr` the default destination).
    #[serde(default)]
    pub audit: Option<crate::audit::AuditCfg>,
    /// Fallback DCQL query sent to the wallet, validated during construction.
    pub dcql: Value,
    /// Internal attribute name -> JSON pointer into the verified claims (for example `/family_name`).
    pub attribute_map: BTreeMap<String, String>,
    /// Pointer of the claim used as `subject_id`.
    pub subject_pointer: String,
    /// go-trust `action.name` for issuers of this backend.
    pub role: String,
    /// go-trust action for mdoc IACA evaluation (defaults to `mdoc-issuer`).
    #[serde(default = "default_mdoc_role")]
    pub mdoc_role: String,
    /// go-trust#309's role-derived action mode: when present, every
    /// credential-issuer trust query (sd-jwt and mdoc alike) sends this ONE
    /// action name and routes in the PDP via
    /// `action.parameters.credential_types` (the vct / doctype — already
    /// carried). Absent ⇒ the legacy per-type names (`role` for sd-jwt,
    /// `mdoc_role` for mdoc). Switch only after the deployment's go-trust
    /// policies are restated in the `action:` + `credential_types:` shape
    /// (#309's sequencing: the PDP first, policies second, this third).
    #[serde(default)]
    pub credential_issuer_action: Option<String>,
    #[serde(default = "default_ttl")]
    pub request_ttl_secs: i64,
    /// Method advertised for request object retrieval. GET remains the default;
    /// POST echoes the wallet's `wallet_nonce` in a re-signed request object.
    #[serde(default = "default_request_uri_method")]
    pub request_uri_method: String,
    /// Reported as `auth_class_ref`.
    #[serde(default)]
    pub auth_class_ref: Option<String>,
    /// Seconds a runner holds the wallet-response processing lease. When the
    /// lease expires without a terminal result (for example after a runner
    /// crash), a retrying wallet re-claims the slot and re-drives
    /// verification. Replay protection and one-time collection are unchanged.
    #[serde(default = "default_processing_lease")]
    pub processing_lease_secs: i64,
    /// Overall seconds to spend processing one claimed wallet response;
    /// must be strictly shorter than the lease. On expiry the flow fails
    /// closed with `processing_deadline` while the claim is still held, so
    /// a stalled PDP or status-list endpoint cannot hang a presentation.
    #[serde(default = "default_processing_deadline")]
    pub processing_deadline_secs: i64,
    /// The V-15 request-refetch grace (issue #163): after the FIRST serve
    /// of the request object, a retry inside this window receives the
    /// identical bytes (a transport retry must not restart the flow); a
    /// later fetch is Gone. The default 60s is the compliant-by-default
    /// reading of the guideline single-fetch rule — one serve, one
    /// idempotent retry window, no harvesting until expiry.
    #[serde(default = "default_request_refetch_grace")]
    pub request_refetch_grace_secs: i64,
    /// Adapter-owned cap on concurrently running response verifications.
    /// A caller whose budget expires while queued is aborted before its
    /// verification job starts; a detached job holds its permit until it
    /// finishes, so sustained overload cannot accumulate unbounded work.
    #[serde(default = "default_max_concurrent_verifications")]
    pub max_concurrent_verifications: usize,
    /// Which JOSE header members may carry a status-list token's signing key:
    /// `x5c` (the certificate-bound default), `jwk` (embedded keys only), or
    /// `x5c-or-jwk` (the `x5c` leaf when the header carries a chain, otherwise
    /// the embedded `jwk` — the shape most status-list issuers actually emit:
    /// IETF Token Status List tokens commonly embed the signer with no chain).
    /// Every other rule — the signature, `sub` binding the token to the
    /// referenced URI, `iat`/`exp` — applies regardless of the carrier.
    #[serde(default)]
    pub status_list_key_source: StatusListKeySource,
    /// The serialized WRPRC (`rc-wrp+jwt` per ETSI TS 119 475 §5.2) of the
    /// FRONTED relying party — the deployment is an intermediary's (the
    /// request-signing key is the intermediary's WRPAC per ETSI TS 119
    /// 411-8). Loaded and validated at startup by the service, re-validated
    /// (freshness) per-request at arm, and carried as the 472-2 §6.3.2.2
    /// `registration_cert` element. Absent — the pre-EAAP request shape —
    /// for a non-intermediary deployment.
    #[serde(default)]
    pub wrprc: Option<String>,
    /// The deployment's transaction-data entries (TS12): base64url JSON
    /// objects the request serves and the KB must bind. Empty by default.
    #[serde(default)]
    pub transaction_data: Vec<String>,
    /// The 472-2 §6.3.2.2 registrar dataset (the B.2 members), the
    /// `registrar_dataset` element. Absent for a non-intermediary deployment.
    #[serde(default)]
    pub verifier_info: Option<Value>,
}

fn default_mdoc_role() -> String {
    "mdoc-issuer".into()
}

fn default_request_uri_method() -> String {
    "get".into()
}

fn default_ttl() -> i64 {
    300
}

fn default_processing_lease() -> i64 {
    60
}

fn default_request_refetch_grace() -> i64 {
    60
}

fn default_processing_deadline() -> i64 {
    45
}

fn default_max_concurrent_verifications() -> usize {
    16
}

/// The terminal decision for one claimed wallet response: the outcome to
/// persist plus the wallet-facing response. Built by the cancellable
/// verification phase and finalized by the caller in a single bounded write,
/// so a cancelled verification can never replace or duplicate a terminal
/// outcome.
/// The per-step wall-clock split of one wallet response, emitted as ONE
/// structured log line when the response completes: the operational answer
/// to "where did the time go", readable straight from the deployment's logs.
/// Milliseconds; every field defaults to zero and is only written when its
/// step actually ran, so early refusals show exactly which steps fired.
#[derive(Default)]
struct ResponseTimings {
    claim_ms: u64,
    admission_ms: u64,
    unseal_ms: u64,
    crypto_ms: u64,
    trust_ms: u64,
    status_ms: u64,
    status_fetch_ms: u64,
    finalize_ms: u64,
}

/// Elapsed whole milliseconds since the given instant.
fn elapsed_ms(started: std::time::Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

/// A cancellation-safe step timer: the elapsed time lands in its field when
/// the guard DROPS — normally when the step's scope ends, but also when the
/// processing budget's timeout cancels the whole future, so a deadline
/// failure still shows which step was the bottleneck. Errors that return
/// early from the step are covered by the same drop.
struct StepTimer<'a> {
    started: std::time::Instant,
    record: &'a mut u64,
}

impl<'a> StepTimer<'a> {
    fn start(record: &'a mut u64) -> Self {
        Self {
            started: std::time::Instant::now(),
            record,
        }
    }
}

impl Drop for StepTimer<'_> {
    fn drop(&mut self) {
        *self.record += elapsed_ms(self.started);
    }
}

/// What the terminal write actually achieved: the decision's own response
/// and refusal code stand only when the outcome persisted as decided.
enum FinalizeOutcome {
    Persisted,
    Conflict,
    StoreError,
}

struct Decision {
    outcome: TerminalOutcome,
    response: Response,
}

impl Decision {
    /// The bound on the persisted failure reason: enough for any honest
    /// sentence, small enough that a hostile or buggy description cannot
    /// bloat every stored flow.
    const DESCRIPTION_LIMIT: usize = 512;

    fn failed(code: &str, response: Response) -> Result<Self> {
        let status = response.status;
        let description = String::from_utf8_lossy(&response.body).into_owned();
        let mut response = Response::json(&serde_json::json!({
            "error": code,
            "error_description": description,
        }))?;
        response.status = status;
        // The bounded, client-safe reason the result page shows: the same
        // description the wallet receives, truncated at a character boundary.
        let mut bounded = description;
        if bounded.len() > Self::DESCRIPTION_LIMIT {
            let mut end = Self::DESCRIPTION_LIMIT;
            while !bounded.is_char_boundary(end) {
                end -= 1;
            }
            bounded.truncate(end);
        }
        Ok(Self {
            outcome: TerminalOutcome::Failed {
                code: code.to_owned(),
                description: bounded,
            },
            response,
        })
    }

    fn done(result: String) -> Result<Self> {
        Ok(Self {
            outcome: TerminalOutcome::Done(result),
            response: Response::json(&serde_json::json!({}))?,
        })
    }
}

/// Configuration of a `zkp_req` (nym_auth) backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkpBackendConfig {
    /// The legacy single `zkp_req` credential query. New configurations may
    /// instead use `profiles` for multiple independently validated presets.
    #[serde(default)]
    pub query: Option<Value>,
    #[serde(default)]
    pub profiles: Vec<ZkpProfileConfig>,
    pub system_id_values: Vec<String>,
    #[serde(default)]
    pub proof_system_values: Vec<String>,
    /// go-trust `action.name` for attestation issuers.
    pub role: String,
    #[serde(default = "default_ttl")]
    pub request_ttl_secs: i64,
    /// Pseudonym handle for the legacy single-query form.
    #[serde(default)]
    pub subject_handle: String,
    /// Internal attribute name -> result handle.
    #[serde(default)]
    pub attribute_map: BTreeMap<String, String>,
    #[serde(default)]
    pub auth_class_ref: Option<String>,
    /// Rulebook verifier identity (`x509_san_dns:` or `semantic_id:`), which
    /// is deliberately distinct from the OpenID4VP x509_hash client ID.
    pub verifier_id: String,
}

/// One independently validated `zkp_req` preset.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkpProfileConfig {
    pub query: Value,
    /// Pseudonym handle that becomes `subject_id`.
    pub subject_handle: String,
    /// Internal attribute name -> result handle.
    #[serde(default)]
    pub attribute_map: BTreeMap<String, String>,
}

// ---- seams ---------------------------------------------------------------------------------

/// The one outbound call: an AuthZEN evaluation against the tenant's go-trust.
/// (tunnelbana's `HttpClient` has only `get` and `post_form`, so a JSON POST needs this seam or an addition upstream.)
#[async_trait]
pub trait PdpClient: Send + Sync {
    async fn evaluate(&self, request: &Value) -> std::result::Result<Value, String>;
}

/// Fetches a JWT status list without doing trust evaluation. The caller still
/// verifies the token and asks go-trust about its signer.
#[async_trait]
pub trait StatusListClient: Send + Sync {
    async fn fetch(&self, uri: &str) -> std::result::Result<String, String>;
}

/// Bounded HTTPS status-list transport for the gateway.
#[cfg(feature = "http")]
pub struct ReqwestStatusListClient {
    client: reqwest::Client,
    public_addresses_only: bool,
}

#[cfg(feature = "http")]
impl ReqwestStatusListClient {
    pub fn new(timeout: std::time::Duration) -> std::result::Result<Self, String> {
        Self::build(timeout, false)
    }

    /// Local conformance testing only. Disables certificate validation and the
    /// public-address egress restriction. Never use this for a real deployment.
    pub fn new_allow_invalid_certificates_for_testing(
        timeout: std::time::Duration,
    ) -> std::result::Result<Self, String> {
        Self::build(timeout, true)
    }

    fn build(
        timeout: std::time::Duration,
        allow_invalid_certificates: bool,
    ) -> std::result::Result<Self, String> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .no_proxy()
            .danger_accept_invalid_certs(allow_invalid_certificates);
        if !allow_invalid_certificates {
            builder = builder.dns_resolver(Arc::new(PublicInternetResolver));
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            public_addresses_only: !allow_invalid_certificates,
        })
    }
}

#[cfg(feature = "http")]
#[async_trait]
impl StatusListClient for ReqwestStatusListClient {
    async fn fetch(&self, uri: &str) -> std::result::Result<String, String> {
        let url = reqwest::Url::parse(uri).map_err(|_| "status_list_invalid_uri")?;
        if url.scheme() != "https" {
            return Err("status_list_uri_not_https".into());
        }
        if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
            return Err("status_list_uri_not_allowed".into());
        }
        if self.public_addresses_only {
            if let Some(host) = url.host_str() {
                let host = host.trim_start_matches('[').trim_end_matches(']');
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    if !is_public_ip(ip) {
                        return Err("status_list_no_public_address".into());
                    }
                }
            }
        }
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(status_request_error)?;
        if !response.status().is_success() {
            return Err(format!("status_list_http_{}", response.status()));
        }
        let body = read_response_bounded(
            response,
            STATUS_LIST_MAX_BYTES,
            "status_list_response_too_large",
        )
        .await?;
        String::from_utf8(body).map_err(|_| "status_list_not_utf8".into())
    }
}

/// Used when no PDP is configured: every evaluation fails, so every presentation is rejected.
pub struct NoPdp;

#[async_trait]
impl PdpClient for NoPdp {
    async fn evaluate(&self, _request: &Value) -> std::result::Result<Value, String> {
        Err("pdp_not_configured".into())
    }
}

/// A real AuthZEN client over HTTP(S): POST `{endpoint}` with the evaluation request. The endpoint is tenant
/// configuration and is never derived from wallet or credential input.
#[cfg(feature = "http")]
pub struct HttpPdp {
    client: reqwest::Client,
    endpoint: String,
    bearer: Option<String>,
}

#[cfg(feature = "http")]
impl HttpPdp {
    /// `endpoint` is the full evaluation URL, for example `https://pdp.example/evaluation`.
    /// Plain http is accepted only for loopback, so a production config cannot downgrade the PDP link.
    pub fn new(
        endpoint: &str,
        bearer: Option<String>,
        timeout: std::time::Duration,
    ) -> std::result::Result<Self, String> {
        Self::build(endpoint, bearer, timeout, false)
    }

    /// Explicit escape hatch for a trusted local development network. Do not use this for a
    /// production PDP connection; production configurations must use HTTPS or loopback.
    pub fn new_allow_http(
        endpoint: &str,
        bearer: Option<String>,
        timeout: std::time::Duration,
    ) -> std::result::Result<Self, String> {
        Self::build(endpoint, bearer, timeout, true)
    }

    fn build(
        endpoint: &str,
        bearer: Option<String>,
        timeout: std::time::Duration,
        allow_http: bool,
    ) -> std::result::Result<Self, String> {
        let url = reqwest::Url::parse(endpoint).map_err(|e| format!("pdp endpoint: {e}"))?;
        let loopback = matches!(
            url.host_str(),
            Some("127.0.0.1") | Some("localhost") | Some("[::1]")
        );
        if url.scheme() != "https" && !(url.scheme() == "http" && (loopback || allow_http)) {
            return Err("pdp endpoint must be https (http only for loopback)".into());
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            endpoint: endpoint.to_owned(),
            bearer,
        })
    }
}

#[cfg(feature = "http")]
#[async_trait]
impl PdpClient for HttpPdp {
    async fn evaluate(&self, request: &Value) -> std::result::Result<Value, String> {
        let mut rb = self.client.post(&self.endpoint).json(request);
        if let Some(b) = &self.bearer {
            rb = rb.bearer_auth(b);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| format!("pdp unreachable: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("pdp status {}", resp.status().as_u16()));
        }
        let body = read_response_bounded(resp, PDP_MAX_BYTES, "pdp response too large").await?;
        siros_verifier_core::json_strict::from_slice(&body)
            .map_err(|_| "pdp response is not json".into())
    }
}

/// Fetch the issuer keys a response's kid-profile SD-JWTs name: one
/// `/.well-known/jwt-vc-issuer` discovery plus one JWKS fetch per unique
/// `(iss, kid, alg)`, all https-only, size-bounded, redirect-free and
/// public-internet-only, so an unverified `iss` can never steer the
/// verifier into a private network. Every failure is logged and skipped:
/// the preload only ever grows from successes, and a token whose key never
/// arrived fails closed at resolution with the missing-key error.
#[cfg(feature = "http")]
pub async fn fetch_issuer_jwks(
    hints: HashSet<(String, String, String)>,
) -> siros_verifier_core::sdjwt::IssuerJwksPreloaded {
    use siros_verifier_core::sdjwt::IssuerJwksPreloaded;
    use std::sync::OnceLock;

    const ISSUER_METADATA_MAX_BYTES: usize = 16 * 1024;
    const ISSUER_JWKS_MAX_BYTES: usize = 64 * 1024;

    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let client = CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicInternetResolver))
            .build()
            .expect("issuer jwks client builds")
    });

    let mut resolved = IssuerJwksPreloaded::default();
    for (iss, kid, alg) in hints {
        match fetch_one_issuer_key(
            client,
            &iss,
            &kid,
            &alg,
            ISSUER_METADATA_MAX_BYTES,
            ISSUER_JWKS_MAX_BYTES,
        )
        .await
        {
            Ok(jwk) => resolved.insert(&iss, &kid, jwk),
            Err(error) => {
                tracing::warn!(iss = %iss, kid = %kid, %error, "issuer jwks resolution failed")
            }
        }
    }
    resolved
}

/// Collect the `(iss, kid, alg)` hints a response's kid-profile SD-JWTs name.
/// Sans-IO and cheap enough for the blocking pool: a peek that fails (an
/// x5c-profile token, an mdoc DeviceResponse, a decoy) or that resolves its
/// own carrier contributes nothing — the format layer re-decides per token
/// at verification.
/// The cap on distinct issuer-key hints per response: the discovery
/// fetch (an issuer-metadata + a JWKS GET per hint) is bounded by
/// this, so a single response cannot drive an unbounded fetch
/// fan-out (the security report's amplification). The bound is
/// enforced BEFORE any fetch, never silently truncating an otherwise
/// valid presentation: a response that names more distinct issuer
/// keys than this refuses the discovery whole.
///
/// The budget is deliberately generous relative to the query surface:
/// the query validator accepts any number of credentials (each
/// possibly \`multiple: true\`), but a genuine response names at most a
/// few distinct issuers (one per credential per presentation). The
/// bound exists for the amplification (a junk response carrying
/// hundreds of distinct slow issuers in a handful of credentials,
/// each presentation a distinct kid), not for genuine cardinality —
/// and the response's own shape check (the credential ids must be
/// exactly the query's) has already run, so every presentation
/// accounted for here was requested.
const MAX_ISSUER_KEY_HINTS: usize = 64;

#[cfg(test)]
mod issuer_hints_budget_tests {
    use super::*;

    /// N real issued SD-JWTs naming N distinct (iss, kid) issuers — the
    /// kid/JWKS profile (no x5c, kid present), the amplification's shape.
    fn distinct_presentation(i: usize) -> String {
        use siros_verifier_core::testutil::{ec_jwk, issue, present, IssueSpec, KbSpec};
        let mut issuer = ec_jwk("ES256", &format!("issuer-{i}"));
        issuer.kid = Some(format!("kid-{i}"));
        let holder = ec_jwk("ES256", &format!("holder-{i}"));
        let mut spec = IssueSpec::new(serde_json::json!({
            "iss": format!("https://slow-{i}.example"),
            "vct": "urn:eudi:pid:1",
            "iat": 1_795_000_000i64, "exp": 1_796_000_000i64,
            "given_name": "Ada",
        }));
        spec.holder_pub = Some(siros_verifier_core::testutil::public_of(&holder));
        spec.conceal = vec![vec![siros_verifier_core::testutil::Seg::Key("given_name")]];
        let issued = issue(&issuer, &spec).expect("the issuer issues");
        present(
            &issued,
            &[0],
            Some(KbSpec {
                holder: &holder,
                aud: "https://verifier.example",
                nonce: "n",
                iat: 1_795_000_000,
            }),
            siros_verifier_core::sdjwt::HashAlg::Sha256,
        )
        .expect("the presentation builds")
    }

    #[test]
    fn a_junk_response_over_budget_is_refused_whole() {
        // The production cap: MAX_ISSUER_KEY_HINTS + 1 distinct issuers
        // refuse the discovery whole (never truncate). Reverting the
        // budget check must fail this test.
        let presentations: Vec<String> = (0..=MAX_ISSUER_KEY_HINTS)
            .map(distinct_presentation)
            .collect();
        let text = serde_json::json!({"pid": presentations}).to_string();
        let err = match issuer_jwks_hints_bounded(&text) {
            Ok(_) => panic!("the over-budget response must refuse"),
            Err(e) => e,
        };
        assert!(
            err.contains("issuer_key_hints_exceeded"),
            "the refusal names the budget: {err}"
        );
    }

    #[test]
    fn a_genuine_response_stays_within_the_budget() {
        // One presentation, one issuer: the budget never bites genuine
        // responses (the review's ninth-key bug — truncation — cannot
        // happen: under budget passes complete).
        let presentations: Vec<String> = vec![distinct_presentation(0)];
        let text = serde_json::json!({"pid": presentations}).to_string();
        let hints = issuer_jwks_hints_bounded(&text).expect("the genuine response passes");
        assert_eq!(hints.len(), 1);
    }

    #[test]
    fn a_nine_credential_valid_response_is_not_truncated() {
        // The review's concrete case: a 9-credential query (multiple or
        // not) with 9 distinct issuers is VALID per the query validator —
        // the budget (64) must not truncate it.
        let presentations: Vec<String> = (0..9).map(distinct_presentation).collect();
        let text = serde_json::json!({
            "a": presentations[..3].to_vec(),
            "b": presentations[3..6].to_vec(),
            "c": presentations[6..].to_vec(),
        })
        .to_string();
        let hints = issuer_jwks_hints_bounded(&text).expect("the valid response passes");
        assert_eq!(
            hints.len(),
            9,
            "all nine distinct issuers survive: no truncation"
        );
    }
}

/// The hints a response names, or the refusal if they exceed the
/// discovery budget. Refusing (not truncating) keeps the resolver's
/// input complete: a valid presentation that happens to name many
/// issuers either fits the budget or is refused loudly, never
/// silently degraded (the ninth-key bug the review caught).
fn issuer_jwks_hints_bounded(
    vp_token_text: &str,
) -> std::result::Result<HashSet<(String, String, String)>, String> {
    let mut hints: HashSet<(String, String, String)> = HashSet::new();
    let Ok(vp) = serde_json::from_str::<serde_json::Value>(vp_token_text) else {
        return Ok(hints);
    };
    let Some(entries) = vp.as_object() else {
        return Ok(hints);
    };
    for value in entries.values() {
        let Some(list) = value.as_array() else {
            continue;
        };
        for presentation in list.iter().filter_map(|item| item.as_str()) {
            if let Ok(Some((iss, kid, alg))) =
                siros_verifier_core::sdjwt::issuer_key_hint(presentation)
            {
                if hints.len() >= MAX_ISSUER_KEY_HINTS {
                    // Over budget: refuse the response whole. The shape
                    // check has already run, so this many distinct
                    // issuers in a requested presentation is either an
                    // amplification or a deployment whose budget needs
                    // raising — both refuse loudly.
                    return Err(format!(
                        "issuer_key_hints_exceeded: the response names more than {MAX_ISSUER_KEY_HINTS} distinct issuer keys — refusing the discovery whole rather than truncating it"
                    ));
                }
                hints.insert((iss, kid, alg));
            }
        }
    }
    Ok(hints)
}

/// One issuer's key: discover `/.well-known/jwt-vc-issuer` under the token's
/// own `iss` (the metadata must name the same issuer), then select the `kid`
/// from the JWKS it points at. Both fetches are https-only, bounded and
/// redirect-free; the selection re-validates the key against the profile's
/// rules (exactly one match, `use`/`alg` agreement, no private material).
#[cfg(feature = "http")]
async fn fetch_one_issuer_key(
    client: &reqwest::Client,
    iss: &str,
    kid: &str,
    alg: &str,
    metadata_max: usize,
    jwks_max: usize,
) -> std::result::Result<jose_rs::jwk::Jwk, String> {
    // The iss is unverified token data: only an https origin with a host,
    // no userinfo and no fragment is ever fetched, and never a private
    // literal address — the DNS resolver hook is not consulted for
    // literals, so the fetch policy checks them itself.
    let url = reqwest::Url::parse(iss).map_err(|_| "issuer is not a URL".to_owned())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("issuer is not an allowed https URL".into());
    }
    reject_non_public(&url)?;
    // SD-JWT VC's issuer-metadata request rule: the well-known segment sits
    // between the authority and the issuer's own path, so a path-based
    // issuer (https://example.com/tenant/1234) discovers at
    // https://example.com/.well-known/jwt-vc-issuer/tenant/1234.
    let mut discovery = url.clone();
    let path = url.path().trim_end_matches('/');
    discovery.set_path(&format!("/.well-known/jwt-vc-issuer{path}"));
    discovery.set_query(None);
    let resp = client
        .get(discovery)
        .send()
        .await
        .map_err(|e| format!("issuer metadata unreachable: {}", e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!("issuer metadata http {}", resp.status().as_u16()));
    }
    let body = read_response_bounded(resp, metadata_max, "issuer metadata too large").await?;
    let metadata: serde_json::Value = siros_verifier_core::json_strict::from_slice(&body)
        .map_err(|_| "issuer metadata is not json".to_owned())?;
    let (metadata_issuer, jwks_uri) =
        siros_verifier_core::sdjwt::parse_jwt_vc_issuer_metadata(&metadata)
            .map_err(|e| format!("issuer metadata: {e}"))?;
    // SD-JWT VC's metadata validation rule: the metadata's issuer must be
    // identical to the token's iss — no normalization, no trimming.
    if metadata_issuer != iss {
        return Err("issuer metadata names a different issuer".into());
    }
    let jwks_url =
        reqwest::Url::parse(&jwks_uri).map_err(|_| "issuer jwks_uri is not a URL".to_owned())?;
    reject_non_public(&jwks_url)?;
    let resp = client
        .get(jwks_url)
        .send()
        .await
        .map_err(|e| format!("issuer jwks unreachable: {}", e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!("issuer jwks http {}", resp.status().as_u16()));
    }
    let body = read_response_bounded(resp, jwks_max, "issuer jwks too large").await?;
    let jwks: serde_json::Value = siros_verifier_core::json_strict::from_slice(&body)
        .map_err(|_| "issuer jwks is not json".to_owned())?;
    siros_verifier_core::sdjwt::select_jwks_key(&jwks, kid, alg)
        .map_err(|e| format!("issuer jwks: {e}"))
}

/// Reject a URL whose host is a literal non-public IP address: the DNS
/// resolver hook never consults for literals, so the fetch policy must
/// check them itself — the same guard the status-list client applies.
#[cfg(feature = "http")]
fn reject_non_public(url: &reqwest::Url) -> std::result::Result<(), String> {
    let Some(host) = url.host_str() else {
        return Err("no host".into());
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !is_public_ip(ip) {
            return Err("not a public address".into());
        }
    }
    Ok(())
}

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    })
}

// ---- trust gate ----------------------------------------------------------------------------

/// go-trust behind the receipt cache: a fresh receipt answers without the network, a stale one is refreshed when
/// the PDP is reachable and used otherwise, a miss needs the PDP, and any failure denies.
pub struct TrustGate {
    audit: Option<std::sync::Arc<crate::audit::Audit>>,
    pdp: Arc<dyn PdpClient>,
    key: std::sync::Arc<dyn kryptering::Signer>,
    verifier: Verifier,
    kid: String,
    iss: String,
    aud: String,
    pdp_id: String,
    max_ttl: i64,
    no_freshness_ttl: i64,
    cache: Mutex<Cache>,
    /// Optional Token Status List resolver. When set, [`TrustGate::verify_status`]
    /// fetches and checks a credential's revocation reference; when unset, a
    /// credential that carries a status reference is refused fail-closed.
    status_list_client: Option<Arc<dyn StatusListClient>>,
    /// Which key carrier the status-list token's signer is resolved by — the
    /// same policy the request-initiated flow applies.
    status_list_key_source: StatusListKeySource,
}

impl TrustGate {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pdp: Arc<dyn PdpClient>,
        key: std::sync::Arc<dyn kryptering::Signer>,
        receipt_key: crate::receipt::ReceiptKey,
        kid: &str,
        iss: &str,
        aud: &str,
        pdp_id: &str,
        max_ttl: i64,
    ) -> Self {
        let mut keys = HashMap::new();
        keys.insert(kid.to_owned(), receipt_key);
        Self {
            audit: None,
            pdp,
            key,
            verifier: Verifier {
                keys,
                iss: iss.into(),
                aud: aud.into(),
                skew: 60,
            },
            kid: kid.into(),
            iss: iss.into(),
            aud: aud.into(),
            pdp_id: pdp_id.into(),
            max_ttl,
            no_freshness_ttl: 300,
            cache: Mutex::new(Cache::new(60)),
            status_list_client: None,
            status_list_key_source: StatusListKeySource::default(),
        }
    }

    /// Give the gate a status-list resolver so [`TrustGate::verify_status`] can
    /// check revocation. `key_source` SHOULD match the request-initiated flow's
    /// so both halves resolve a status-list signer's key the same way.
    pub fn with_status_list(
        mut self,
        client: Arc<dyn StatusListClient>,
        key_source: StatusListKeySource,
    ) -> Self {
        self.status_list_client = Some(client);
        self.status_list_key_source = key_source;
        self
    }

    /// Resolve and check a credential's Token Status List reference. `Ok(())`
    /// means not revoked — either the credential carries no reference, or the
    /// list was fetched, its signer trusted, and the bit read as valid. `Err`
    /// is a stable refusal reason (`status_list_unavailable`,
    /// `invalid_status_list`, `status_list_signer_not_trusted`,
    /// `trust_unavailable`, `credential_revoked`). Fail-closed: a reference
    /// with no configured resolver is refused, never ignored.
    pub async fn verify_status(
        &self,
        reference: Option<&siros_verifier_core::sdjwt::StatusRef>,
        now: i64,
    ) -> std::result::Result<(), String> {
        let Some(reference) = reference else {
            return Ok(());
        };
        let Some(client) = &self.status_list_client else {
            return Err("status_list_unavailable".into());
        };
        let token = client.fetch(&reference.uri).await.map_err(|e| {
            // The URI may carry a per-credential identifier — operator log only.
            tracing::warn!(error = %e, uri = %reference.uri, "push status list fetch failed");
            "status_list_unavailable".to_string()
        })?;
        let resolver = StatusListKeyResolver {
            source: self.status_list_key_source,
        };
        let token =
            siros_verifier_core::status_list::verify_token(&token, &reference.uri, &resolver, now)
                .map_err(|e| {
                    tracing::warn!(error = %e, "push status list token rejected");
                    "invalid_status_list".to_string()
                })?;
        let status =
            siros_verifier_core::status_list::status_at(&token, reference).map_err(|e| {
                tracing::warn!(error = %e, "push status list lookup failed");
                "invalid_status_list".to_string()
            })?;
        // The status-list signer is judged like any other issuer (go-trust #270
        // / #81): the token's `iss` names the list, and the signer's own
        // certificate policy is the role policy.
        let query = TrustQuery::for_status_list_signer(&token.issuer);
        match self.permits(&query.to_authzen(), now).await {
            Ok(true) => {}
            Ok(false) => return Err("status_list_signer_not_trusted".into()),
            Err(_) => return Err("trust_unavailable".into()),
        }
        if status != 0 {
            return Err("credential_revoked".into());
        }
        Ok(())
    }

    pub fn with_no_freshness_ttl(mut self, secs: i64) -> Self {
        self.no_freshness_ttl = secs;
        self
    }

    /// The audit emitter shares the receipt signer's key: one Audit instance
    /// is built at boot and referenced by both the backend and the gate.
    pub fn with_audit(mut self, audit: std::sync::Arc<crate::audit::Audit>) -> Self {
        self.audit = Some(audit);
        self
    }

    pub async fn permits(&self, request: &Value, now: i64) -> std::result::Result<bool, String> {
        let looked = self
            .cache
            .lock()
            .expect("cache")
            .get(&self.verifier, request, now)
            .map_err(|e| e.to_string())?;
        let fallback = match looked {
            Lookup::Fresh(r) => return Ok(r.decision),
            Lookup::Stale(r) => Some(r),
            Lookup::Miss => None,
        };
        match self.refresh(request, now).await {
            Ok(decision) => Ok(decision),
            // PDP unreachable or answered badly: a still-valid stale receipt may be used, nothing else.
            Err(_) if fallback.is_some() => Ok(fallback.expect("checked").decision),
            Err(e) => Err(e),
        }
    }

    async fn refresh(&self, request: &Value, now: i64) -> std::result::Result<bool, String> {
        let raw = self.pdp.evaluate(request).await?;
        let answer = parse_authzen_response(&raw)?;
        let pol = IssuePolicy {
            iss: &self.iss,
            aud: &self.aud,
            kid: &self.kid,
            pdp: &self.pdp_id,
            max_ttl: if answer.trust_data.is_empty() {
                self.max_ttl.min(self.no_freshness_ttl)
            } else {
                self.max_ttl
            },
            deny_ttl: 300,
            refresh_num: 1,
            refresh_den: 2,
        };
        let jws = receipt::issue(self.key.as_ref(), &pol, request, &answer, now)
            .map_err(|e| e.to_string())?;
        // Verify what we are about to rely on, the same way every later cache hit will.
        let r = self
            .verifier
            .verify(&jws, request, now)
            .map_err(|e| e.to_string())?;
        self.cache
            .lock()
            .expect("cache")
            .put(request, jws)
            .map_err(|e| e.to_string())?;
        Ok(r.decision)
    }

    /// Evaluate `request` and return the sealed decision receipt as a JWS,
    /// together with the decision — for a caller that must hand the receipt
    /// back (e.g. the synchronous push-presentation endpoint, where the sealed
    /// receipt is the response to the submission). Like [`Self::refresh`] it
    /// evaluates the PDP, issues the receipt over the exact request, and
    /// self-verifies it before returning; it also caches it so a following
    /// [`Self::permits`] on the same request is a fresh hit. Fail-closed: a PDP
    /// error propagates (no stale fallback — the receipt must reflect THIS
    /// evaluation).
    pub async fn issue_receipt(
        &self,
        request: &Value,
        now: i64,
    ) -> std::result::Result<(bool, String), String> {
        let raw = self.pdp.evaluate(request).await?;
        let answer = parse_authzen_response(&raw)?;
        let pol = IssuePolicy {
            iss: &self.iss,
            aud: &self.aud,
            kid: &self.kid,
            pdp: &self.pdp_id,
            max_ttl: if answer.trust_data.is_empty() {
                self.max_ttl.min(self.no_freshness_ttl)
            } else {
                self.max_ttl
            },
            deny_ttl: 300,
            refresh_num: 1,
            refresh_den: 2,
        };
        let jws = receipt::issue(self.key.as_ref(), &pol, request, &answer, now)
            .map_err(|e| e.to_string())?;
        let r = self
            .verifier
            .verify(&jws, request, now)
            .map_err(|e| e.to_string())?;
        self.cache
            .lock()
            .expect("cache")
            .put(request, jws.clone())
            .map_err(|e| e.to_string())?;
        Ok((r.decision, jws))
    }
}

/// AuthZEN response -> [`PdpAnswer`]. `decision` must be a boolean. Everything in `context` is optional, and so is
/// every timestamp inside `trust_data`: go-trust registries differ — its whitelist answers with no `context.id` and
/// no `trust_data`, and its always-trusted registry answers with an id, a reason, and a `trust_data` entry that
/// carries no timestamps. What is present must be well-formed: an id must be a non-empty string, a `trust_data`
/// entry must be an object, and a timestamp must be a string that parses — a present value of the wrong type is
/// malformed, never silently absent. Lifetime is the gate's call, not this parser's: an answer with no `trust_data`
/// at all gets the gate's conservative default lifetime, while timestamp-less entries are still trust data and the
/// receipt lives the tenant ceiling, clamped by any `next_update` that is present.
pub fn parse_authzen_response(v: &Value) -> std::result::Result<PdpAnswer, String> {
    let decision = v
        .get("decision")
        .and_then(Value::as_bool)
        .ok_or("pdp_decision_missing")?;
    let ctx = v.get("context");
    let id = match ctx.and_then(|c| c.get("id")) {
        None | Some(Value::Null) => format!("local-{}", new_flow_id()),
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(_) => return Err("pdp_context_id_invalid".into()),
    };
    // #151: present-but-non-array trust_data is an ERROR, not an
    // absence — the registry's next_update restriction must not drop
    // silently when the PDP's shape changes or a gateway mangles it.
    let mut trust_data = vec![];
    let trust_data_value = ctx.and_then(|c| c.get("trust_data"));
    if matches!(trust_data_value, Some(v) if !matches!(v, Value::Array(_) | Value::Null)) {
        return Err("trust_data_not_array".into());
    }
    if let Some(a) = trust_data_value.and_then(Value::as_array) {
        for entry in a {
            // An entry that is not an object is malformed evidence, not empty
            // evidence: reject the whole answer rather than receipt a
            // placeholder entry.
            let Value::Object(fields) = entry else {
                return Err("trust_data_entry_not_object".into());
            };
            // A timestamp may be omitted (go-trust's always-trusted registry
            // carries none), but one that is present must be a string that
            // parses — a present non-string value is malformed, not absent,
            // the same distinction the context.id check makes.
            let ts = |k: &str| -> std::result::Result<Option<i64>, String> {
                match fields.get(k) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(s)) => siros_verifier_core::mdoc::parse_utc(s)
                        .map(Some)
                        .map_err(|e| e.to_string()),
                    Some(_) => Err("trust_data_timestamp_not_string".into()),
                }
            };
            trust_data.push(TrustData {
                registry: fields
                    .get("registry")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                as_of: ts("as_of")?,
                next_update: ts("next_update")?,
            });
        }
    }
    let reasons = ctx
        .and_then(|c| c.get("reason"))
        .map(|r| match r {
            Value::String(s) => vec![s.clone()],
            Value::Object(o) => o.keys().cloned().collect(),
            _ => vec![],
        })
        .unwrap_or_default();
    Ok(PdpAnswer {
        decision,
        id,
        reasons,
        trust_data,
    })
}

// ---- the backend ---------------------------------------------------------------------------

/// A verified-outcome event: the WMP relay leg's input (issue #92's
/// sibling, WMP-SURFACE §4). The plugin emits one per successful
/// presentation; the service's [wmp] block drains it.
#[derive(Debug, Clone)]
pub struct VerifiedOutcomeEvent {
    /// How the flow was invoked: `qr` | `dc-api` | `link` | `wmp-request`.
    pub flow_kind: String,
    /// The requester (the OIDC client id / the WMP initiator).
    pub requester: String,
    /// The credential type ids presented (the vct / doctype).
    pub credential_types: Vec<String>,
    /// The raw presentation tokens (the QERDS evidence model's
    /// consignment payload — the raw vp_token IS the wire form).
    pub vp_tokens: Vec<String>,
}

/// One retained signing generation: the signer and its chain. The
/// rotation window holds these so in-flight flows created before a
/// rotation complete under the pair they were created with.
type SignerGeneration = (std::sync::Arc<dyn kryptering::Signer>, Vec<Vec<u8>>);

pub struct VpBackend {
    name: String,
    module_base: String,
    /// The verified-outcome sink (the WMP relay leg's input): when
    /// present, every successful presentation emits the process
    outcome_sink: Option<tokio::sync::mpsc::UnboundedSender<VerifiedOutcomeEvent>>,
    cfg: VpBackendConfig,
    store: Arc<dyn FlowStore>,
    verification_permits: Arc<tokio::sync::Semaphore>,
    /// The same cap for the cryptographic verification jobs themselves:
    /// a permit is held inside the blocking job until it finishes, so
    /// detached (caller-abandoned) jobs and the blocking pool's queue can
    crypto_permits: Arc<tokio::sync::Semaphore>,
    sealer: SessionSealer,
    gate: TrustGate,
    signer: Arc<dyn kryptering::Signer>,
    /// The JWS alg the signer signs with (ES256/ES384), derived from
    /// the leaf certificate's curve — the armed request, the re-sign
    signing_alg: String,
    chain_der: Vec<Vec<u8>>,
    /// Retained previous request-signing key/chain generations, most
    /// recent rotation first. In-flight flows created before a rotation
    /// are re-signed (`request_uri_method = "post"`) by the pair they
    /// were created under — the re-issued request must carry the chain
    /// its `client_id` hashes from. New flows always use the current
    previous_signers: Vec<SignerGeneration>,
    clock: Clock,
    status_list_client: Option<Arc<dyn StatusListClient>>,
    zkp: Option<ZkpMode>,
    /// The SET audit emitter (issue #170): `None` when `[audit]` is
    /// absent from the config — zero emission, unchanged behavior.
    audit: Option<crate::audit::Audit>,
}

struct ZkpMode {
    cfg: ZkpBackendConfig,
    verifier: std::sync::Arc<ZkpVerifier>,
    profiles: Vec<ZkpProfile>,
    vp_formats: Value,
}

struct ZkpProfile {
    cfg: ZkpProfileConfig,
    plan: siros_dc_matcher_core::zkp_req::Plan,
}

impl ZkpMode {
    fn new(zcfg: ZkpBackendConfig, verifier: ZkpVerifier) -> Result<Self> {
        let mut offered = serde_json::json!({ "system_id_values": zcfg.system_id_values });
        if !zcfg.proof_system_values.is_empty() {
            offered["proof_system_values"] = serde_json::json!(zcfg.proof_system_values);
        }
        let vp_formats = serde_json::json!({ "zkp_req": offered });
        let metadata = serde_json::json!({ "vp_formats_supported": vp_formats }).to_string();
        let mut configs = Vec::new();
        if let Some(query) = zcfg.query.clone() {
            configs.push(ZkpProfileConfig {
                query,
                subject_handle: zcfg.subject_handle.clone(),
                attribute_map: zcfg.attribute_map.clone(),
            });
        }
        configs.extend(zcfg.profiles.clone());
        if configs.is_empty() {
            return Err(Error::Config(
                "at least one zkp_req query profile is required".into(),
            ));
        }
        let mut profiles: Vec<ZkpProfile> = Vec::with_capacity(configs.len());
        for cfg in configs {
            let dcql = Self::dcql(&cfg);
            if profiles
                .iter()
                .any(|profile| Self::dcql(&profile.cfg) == dcql)
            {
                return Err(Error::Config(
                    "two zkp_req profiles contain the same query".into(),
                ));
            }
            let plan =
                siros_dc_matcher_core::zkp_req::plan(&cfg.query.to_string(), Some(&metadata))
                    .map_err(|e| Error::Config(format!("zkp query: {}", e.code())))?;
            siros_dc_matcher_core::zkp_req::unsatisfiable(&plan).map_err(|e| {
                Error::Config(format!("zkp query cannot be satisfied: {}", e.code()))
            })?;
            let handles: Vec<&str> = plan.functions.iter().map(|f| f.handle.as_str()).collect();
            let pseudonyms: Vec<&str> = plan
                .functions
                .iter()
                .filter(|f| f.function_id == "pseudonym")
                .map(|f| f.handle.as_str())
                .collect();
            if !pseudonyms.contains(&cfg.subject_handle.as_str()) {
                return Err(Error::Config(format!(
                    "subject_handle {:?} is not a pseudonym handle of the query ({pseudonyms:?})",
                    cfg.subject_handle
                )));
            }
            for (k, h) in &cfg.attribute_map {
                if !handles.contains(&h.as_str()) {
                    return Err(Error::Config(format!(
                        "attribute {k}: no result handle {h:?} in the query"
                    )));
                }
            }
            profiles.push(ZkpProfile { cfg, plan });
        }
        Ok(Self {
            cfg: zcfg,
            verifier: std::sync::Arc::new(verifier),
            profiles,
            vp_formats,
        })
    }

    fn dcql(cfg: &ZkpProfileConfig) -> Value {
        serde_json::json!({ "credentials": [cfg.query] })
    }

    fn default_profile(&self) -> &ZkpProfile {
        &self.profiles[0]
    }

    fn profile_for_query(&self, query: &Value) -> Option<&ZkpProfile> {
        self.profiles
            .iter()
            .find(|profile| Self::dcql(&profile.cfg) == *query)
    }
}

fn is_zkp_query(query: &Value) -> bool {
    query
        .get("credentials")
        .and_then(Value::as_array)
        .is_some_and(|credentials| {
            credentials.iter().any(|credential| {
                credential.get("format").and_then(Value::as_str) == Some("zkp_req")
            })
        })
}

/// The full ISO 639-1 two-letter registry plus `und` — the finite, stable set
/// of BCP-47 primary language subtags — mirroring the client-side
/// `presentation-flow.js` claim-label logic (#47). A pattern like "2-3
/// lowercase letters" would also strip real claim names (mdoc's `sex`,
/// `age`, neither a registered 639-1 code), so membership is checked against
/// this list; regional and script variants (`nl-BE`, `en-Latn`) split at the
/// first hyphen, the primary must be in the set and the remainder subtag-shaped.
const ISO_639_1: &[&str] = &[
    "aa", "ab", "ae", "af", "ak", "am", "an", "ar", "as", "av", "ay", "az", "ba", "be", "bg", "bh",
    "bi", "bm", "bn", "bo", "br", "bs", "ca", "ce", "ch", "co", "cr", "cs", "cu", "cv", "cy", "da",
    "de", "dv", "dz", "ee", "el", "en", "eo", "es", "et", "eu", "fa", "ff", "fi", "fj", "fo", "fr",
    "fy", "ga", "gd", "gl", "gn", "gu", "gv", "ha", "he", "hi", "ho", "hr", "ht", "hu", "hy", "hz",
    "ia", "id", "ie", "ig", "ii", "ik", "io", "is", "it", "iu", "ja", "jv", "ka", "kg", "ki", "kj",
    "kk", "kl", "km", "kn", "ko", "kr", "ks", "ku", "kv", "kw", "ky", "la", "lb", "lg", "li", "ln",
    "lo", "lt", "lu", "lv", "mg", "mh", "mi", "mk", "ml", "mn", "mr", "ms", "mt", "my", "na", "nb",
    "ne", "ng", "nl", "nn", "no", "nr", "nv", "ny", "oc", "oj", "om", "or", "os", "pa", "pi", "pl",
    "ps", "pt", "qu", "rm", "rn", "ro", "ru", "rw", "sa", "sc", "sd", "se", "sg", "si", "sk", "sl",
    "sm", "sn", "so", "sq", "sr", "ss", "st", "su", "sv", "sw", "ta", "te", "tg", "th", "ti", "tk",
    "tl", "tn", "to", "tr", "ts", "tt", "tw", "ty", "ug", "uk", "ur", "uz", "ve", "vi", "vo", "wa",
    "wo", "xh", "yi", "yo", "za", "zh", "zu",
];

/// True when the path segment is a BCP-47 language tag — a JSON-LD
/// language-map key, not a claim type. Mirrors the client-side
/// `isLanguageTag` (#47).
fn is_language_tag(segment: &str) -> bool {
    let (primary, subtags) = match segment.split_once('-') {
        Some((p, rest)) => (p, rest.split('-').collect::<Vec<_>>()),
        None => (segment, Vec::new()),
    };
    (primary == "und" || ISO_639_1.contains(&primary))
        && subtags
            .iter()
            .all(|subtag| !subtag.is_empty() && subtag.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// The attribute-name fallback for a DCQL claim without an id: the last path
/// segment, skipping trailing BCP-47 language tags. The registry's catalog
/// DCQL carries no claim ids and descends into JSON-LD language maps
/// (`["credentialSubject","hasClaim","awardedBy","awardingBody","legalName","nl"]`),
/// so the raw last segment names the attribute after the LANGUAGE (`nl`),
/// not the claim (`legalName`) — the result page then renders `nl: ArtEZ`
/// instead of `legalName: ArtEZ`. The skip walks trailing tags while a claim
/// name remains beneath them (index > 1: a language map always descends
/// under a claim name, root → claimName → tag); a two-segment scalar path
/// (`["credentialSubject","id"]`) keeps its final segment even when it
/// collides with a language code ("id" is Indonesian in ISO 639-1).
fn last_non_language_segment(path: &[Value]) -> Option<String> {
    // Walk back over trailing segments: language tags skip (the claim's
    // name sits beneath them), and non-string members skip too — DCQL
    // paths may end in null (the array-index selector:
    // ["nationalities", null] is a valid path selecting every array
    // element), and the pre-existing fallback took the last STRING
    // segment, never panicking on a non-string one.
    let mut idx = path.len().checked_sub(1)?;
    while idx > 1 {
        match path.get(idx).and_then(Value::as_str) {
            Some(segment) if is_language_tag(segment) => idx -= 1,
            Some(segment) => return Some(segment.to_owned()),
            None => idx -= 1,
        }
    }
    // The scalar depth (index <= 1): the segment here IS the claim name,
    // even when it collides with a language code ("id" is Indonesian in
    // ISO 639-1) or is a non-string selector. Take the first string at or
    // beneath the depth boundary — matching the previous find_map's
    // take-the-last-string behavior for every shape.
    (0..=idx)
        .rev()
        .find_map(|i| path.get(i).and_then(Value::as_str).map(str::to_owned))
}

fn request_profile(
    request: &InternalData,
    defaults: &VpBackendConfig,
) -> Result<(Value, BTreeMap<String, String>, String)> {
    let Some(raw) = request.attr_first(ui::DCQL_ATTRIBUTE) else {
        return Ok((
            defaults.dcql.clone(),
            defaults.attribute_map.clone(),
            defaults.subject_pointer.clone(),
        ));
    };
    if raw.len() > 64 * 1024 {
        return Err(Error::BadRequest("DCQL exceeds 64 KiB".into()));
    }
    let dcql = siros_verifier_core::json_strict::from_slice(raw.as_bytes())
        .map_err(|_| Error::BadRequest("DCQL is not valid strict JSON".into()))?;
    oid4vp::validate_dcql_query(&dcql).map_err(|e| Error::BadRequest(e.to_string()))?;

    let mut attributes = BTreeMap::new();
    let mut subject_pointer = None;
    for credential in dcql["credentials"]
        .as_array()
        .expect("validated credentials")
    {
        for claim in credential
            .get("claims")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let path = claim["path"].as_array().expect("validated claim path");
            let pointer = format!(
                "/{}",
                path.iter()
                    .filter_map(|segment| {
                        segment
                            .as_str()
                            .map(|segment| segment.replace('~', "~0").replace('/', "~1"))
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            );
            if subject_pointer.is_none() {
                subject_pointer = Some(pointer.clone());
            }
            let base = claim
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    // The nameless-claim fallback skips trailing language
                    // tags: the registry's language-map paths name the
                    // attribute after the claim type (legalName), never the
                    // language (nl). Claim ids, when the registry data
                    // carries them, still win — and remain the real fix at
                    // the data layer (#43's registry half).
                    last_non_language_segment(path)
                })
                .expect("validated non-empty path");
            let mut name = base.clone();
            let mut suffix = 2;
            while attributes.contains_key(&name) {
                name = format!("{base}_{suffix}");
                suffix += 1;
            }
            attributes.insert(name, pointer);
        }
    }
    if attributes.is_empty() {
        return Ok((
            dcql,
            defaults.attribute_map.clone(),
            defaults.subject_pointer.clone(),
        ));
    }
    Ok((dcql, attributes, subject_pointer.expect("a claim path")))
}

/// The human-readable reason a status-list token was refused, from the SDK's
/// stable kind strings (`status_list_uri_mismatch`,
/// `status_list_missing_iat`, `status list token carries no x5c chain`, ...):
/// what failed and why, phrased for the result page — not the bare error code
/// repeated twice.
///
/// Only the stable kind travels to the client. The SDK's kind strings are
/// fixed machine codes, but some carry derived detail after a `": "` — parser
/// messages over attacker-controlled input, and the credential's own status
/// URI — which must not reach a persisted, client-visible description. The
/// full error is logged server-side; only the kind leaves the verifier.
fn status_list_reason(error: &siros_verifier_core::Error) -> String {
    let detail = match error {
        siros_verifier_core::Error::Malformed(detail)
        | siros_verifier_core::Error::Integrity(detail)
        | siros_verifier_core::Error::Policy(detail)
        | siros_verifier_core::Error::Crypto(detail) => detail.clone(),
        other => other.to_string(),
    };
    let kind = match detail.split_once(": ") {
        Some((kind, _detail)) => kind.to_owned(),
        None => detail,
    };
    format!("the credential's status list could not be verified: {kind}")
}

/// A status-list check refusal: the stable machine `code` for the API and
/// logs, plus a human-readable `description` — the underlying reason, not
/// the code repeated — for the verifier's result page and the wallet.
struct StatusListRefusal {
    code: &'static str,
    status: u16,
    description: String,
}

/// The JWS alg name for the request signer — derived from the leaf
/// certificate's curve: ES256 for P-256, ES384 for P-384. The armed
/// request's signing alg, the re-sign path, and the AS metadata's
/// advertised list all follow the signing key's own curve, never a
/// literal.
fn signing_alg_name(chain_der: &[Vec<u8>]) -> String {
    match chain_der
        .first()
        .map(|leaf| siros_verifier_core::sdjwt::jwk_from_cert_der(leaf))
    {
        Some(Ok(jwk)) => {
            let crv = jwk.crv.clone().unwrap_or_else(|| "P-256".into());
            match crv.as_str() {
                "P-384" => "ES384".to_owned(),
                _ => "ES256".to_owned(),
            }
        }
        _ => "ES256".to_owned(),
    }
}

impl VpBackend {
    /// Emit the verified-outcome event (the WMP relay leg's input).
    /// Called on the DONE path only — refusals carry no credential
    /// material and mint no event.
    fn emit_outcome(&self, event: VerifiedOutcomeEvent) {
        if let Some(sink) = &self.outcome_sink {
            let _ = sink.send(event);
        }
    }

    /// Attach the verified-outcome sink (the WMP relay leg's input):
    /// the backend emits one event per successful presentation.
    pub fn with_outcome_sink(
        mut self,
        sink: tokio::sync::mpsc::UnboundedSender<VerifiedOutcomeEvent>,
    ) -> Self {
        self.outcome_sink = Some(sink);
        self
    }

    pub fn new(
        name: &str,
        module_base: &str,
        cfg: VpBackendConfig,
        gate: TrustGate,
        signer: Arc<dyn kryptering::Signer>,
        chain_der: Vec<Vec<u8>>,
        clock: Clock,
    ) -> Result<Self> {
        Self::new_inner(
            name,
            module_base,
            cfg,
            gate,
            signer,
            chain_der,
            clock,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        name: &str,
        module_base: &str,
        cfg: VpBackendConfig,
        gate: TrustGate,
        signer: Arc<dyn kryptering::Signer>,
        chain_der: Vec<Vec<u8>>,
        clock: Clock,
        zkp_validated: bool,
    ) -> Result<Self> {
        if is_zkp_query(&cfg.dcql) && !zkp_validated {
            return Err(Error::Config(
                "zkp_req fallback requires specialized validation".into(),
            ));
        }
        if !is_zkp_query(&cfg.dcql) {
            oid4vp::validate_dcql_query(&cfg.dcql)
                .map_err(|e| Error::Config(format!("dcql: {e}")))?;
        }
        // V-15 (issue #163): the German guidelines cap the request TTL at
        // 10 minutes (LoA substantial) and recommend 5 at LoA high. The
        // 300 default IS the LoA-high recommendation; the ceiling admits
        // no configuration beyond the substantial cap.
        if cfg.request_ttl_secs <= 0 || cfg.request_ttl_secs > 600 {
            return Err(Error::Config(
                "request_ttl_secs must be 1..=600 (the German guidelines cap LoA substantial at 10 minutes; the default 300 is the LoA-high recommendation)".into(),
            ));
        }
        if cfg.request_refetch_grace_secs < 0 || cfg.request_refetch_grace_secs > 600 {
            return Err(Error::Config(
                "request_refetch_grace_secs must be 0..=600 (0 refuses every retry: strict single-fetch)".into(),
            ));
        }
        if cfg.processing_lease_secs <= 0 || cfg.processing_lease_secs > 900 {
            return Err(Error::Config(
                "processing_lease_secs must be 1..=900 (the deadline \
                 accommodation below enforces the effective minimum of the \
                 flow-store write bound plus one second)"
                    .into(),
            ));
        }
        // The write-bound accommodation below (deadline + bound <= lease, with
        // deadline >= 1) already forces the lease above the write bound, so
        // no separate lease floor is needed.
        if cfg.processing_deadline_secs <= 0 || cfg.processing_deadline_secs > 900 {
            return Err(Error::Config(
                "processing_deadline_secs must be 1..=900".into(),
            ));
        }
        if cfg.processing_deadline_secs + FLOW_STORE_WRITE_BOUND_SECS > cfg.processing_lease_secs {
            return Err(Error::Config(
                "processing_deadline_secs must leave room for the flow-store write bound".into(),
            ));
        }
        if cfg.max_concurrent_verifications == 0 || cfg.max_concurrent_verifications > 512 {
            return Err(Error::Config(
                "max_concurrent_verifications must be 1..=512".into(),
            ));
        }
        if !matches!(cfg.request_uri_method.as_str(), "get" | "post") {
            return Err(Error::Config(
                "request_uri_method must be get or post".into(),
            ));
        }
        for (k, p) in cfg
            .attribute_map
            .iter()
            .chain([(&"subject".to_string(), &cfg.subject_pointer)])
        {
            if !p.is_empty() && !p.starts_with('/') {
                return Err(Error::Config(format!(
                    "attribute {k}: pointer must start with '/'"
                )));
            }
        }
        let verification_permits = Arc::new(tokio::sync::Semaphore::new(
            cfg.max_concurrent_verifications,
        ));
        let crypto_permits = Arc::new(tokio::sync::Semaphore::new(
            cfg.max_concurrent_verifications,
        ));
        // The audit emitter (issue #170): built from `[audit]` BEFORE `cfg`
        // and `gate` move into the struct; the gate gets a handle so the
        // receipt-issuance site emits `receipt:issued` with the same key.
        let audit = crate::audit::Audit::from_config(&cfg.audit, signer.clone())?;
        let gate = match &audit {
            Some(a) => gate.with_audit(std::sync::Arc::new(a.clone())),
            None => gate,
        };
        Ok(Self {
            name: name.into(),
            module_base: module_base.into(),
            cfg,
            store: Arc::new(MemoryFlowStore::default()),
            verification_permits,
            crypto_permits,
            sealer: SessionSealer::from_master(&random_master(), name)
                .map_err(|e| Error::Internal(format!("session sealer: {}", e.code())))?,
            gate,
            signer,
            signing_alg: signing_alg_name(&chain_der),
            chain_der,
            previous_signers: Vec::new(),
            clock,
            status_list_client: None,
            zkp: None,
            outcome_sink: None,
            audit,
        })
    }

    /// A `zkp_req` backend. Responses are verified by `verifier`, with every
    /// attestation issuer judged through the same trust gate as other formats.
    #[allow(clippy::too_many_arguments)]
    pub fn new_zkp(
        name: &str,
        module_base: &str,
        zcfg: ZkpBackendConfig,
        gate: TrustGate,
        signer: Arc<dyn kryptering::Signer>,
        chain_der: Vec<Vec<u8>>,
        verifier: ZkpVerifier,
        clock: Clock,
    ) -> Result<Self> {
        let mode = ZkpMode::new(zcfg, verifier)?;
        let cfg = VpBackendConfig {
            audit: None,
            dcql: ZkpMode::dcql(&mode.default_profile().cfg),
            attribute_map: BTreeMap::new(),
            subject_pointer: String::new(),
            role: mode.cfg.role.clone(),
            mdoc_role: String::new(),
            credential_issuer_action: None,
            request_ttl_secs: mode.cfg.request_ttl_secs,
            request_uri_method: default_request_uri_method(),
            auth_class_ref: mode.cfg.auth_class_ref.clone(),
            transaction_data: Vec::new(),
            processing_lease_secs: default_processing_lease(),
            processing_deadline_secs: default_processing_deadline(),
            request_refetch_grace_secs: default_request_refetch_grace(),
            max_concurrent_verifications: default_max_concurrent_verifications(),
            status_list_key_source: StatusListKeySource::default(),
            wrprc: None,
            verifier_info: None,
        };
        let mut backend =
            Self::new_inner(name, module_base, cfg, gate, signer, chain_der, clock, true)?;
        backend.zkp = Some(mode);
        Ok(backend)
    }

    /// Construct a backend with ZKP support and a fallback validated against
    /// the configured profiles. Non-ZKP fallbacks remain valid alongside ZKP.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_zkp(
        name: &str,
        module_base: &str,
        cfg: VpBackendConfig,
        zcfg: ZkpBackendConfig,
        gate: TrustGate,
        signer: Arc<dyn kryptering::Signer>,
        chain_der: Vec<Vec<u8>>,
        verifier: ZkpVerifier,
        clock: Clock,
    ) -> Result<Self> {
        let mode = ZkpMode::new(zcfg, verifier)?;
        Self::validate_zkp_fallback(&mode, &cfg.dcql)?;
        let mut backend =
            Self::new_inner(name, module_base, cfg, gate, signer, chain_der, clock, true)?;
        backend.zkp = Some(mode);
        Ok(backend)
    }

    fn validate_zkp_fallback(mode: &ZkpMode, dcql: &Value) -> Result<()> {
        // A ZKP fallback must be exactly one of the queries just validated.
        // Non-ZKP fallbacks remain valid alongside ZKP and are checked in `new`.
        if is_zkp_query(dcql) && mode.profile_for_query(dcql).is_none() {
            return Err(Error::Config(
                "fallback DCQL must match a configured zkp_req profile".into(),
            ));
        }
        Ok(())
    }

    /// Add `zkp_req` alongside the backend's existing SD-JWT/mdoc profiles.
    /// The configured query is the only ZK query accepted from the UI.
    pub fn with_zkp(mut self, zcfg: ZkpBackendConfig, verifier: ZkpVerifier) -> Result<Self> {
        let mode = ZkpMode::new(zcfg, verifier)?;
        Self::validate_zkp_fallback(&mode, &self.cfg.dcql)?;
        self.zkp = Some(mode);
        Ok(self)
    }

    /// Inject shared flow/replay storage. Every replica must use the same store.
    pub fn with_flow_store(mut self, store: Arc<dyn FlowStore>) -> Self {
        self.store = store;
        self
    }

    /// Share the verification-admission pool with other backend instances:
    /// one admission budget across every backend that receives it.
    pub fn with_verification_permits(mut self, permits: Arc<tokio::sync::Semaphore>) -> Self {
        self.verification_permits = permits;
        self
    }

    /// Override the per-tenant sealing key. Shared-store deployments must construct every
    /// instance from the same high-entropy master secret and tenant name.
    pub fn with_session_sealer(mut self, sealer: SessionSealer) -> Self {
        self.sealer = sealer;
        self
    }

    /// Enable bounded HTTPS status-list retrieval for SD-JWT credentials that
    /// carry a `status.status_list` reference.
    pub fn with_status_list_client(mut self, client: Arc<dyn StatusListClient>) -> Self {
        self.status_list_client = Some(client);
        self
    }

    /// Retain previous request-signing key/chain generations for a rotation
    /// window (most recent first). In-flight flows are re-signed by the pair
    /// they were created under; new flows always use the current pair. Each
    /// previous chain must be non-empty, and its leaf must differ from the
    /// current leaf and every other previous leaf — matching a flow to its
    /// generation is by leaf, so a duplicate would be ambiguous.
    pub fn with_previous_request_signers(
        mut self,
        previous: Vec<(kryptering::SoftwareSigner, Vec<Vec<u8>>)>,
    ) -> Result<Self> {
        let current_leaf = self.chain_der.first();
        let mut leaves: Vec<&Vec<u8>> = current_leaf.into_iter().collect();
        for (i, (_, chain)) in previous.iter().enumerate() {
            let leaf = chain.first().ok_or_else(|| {
                Error::Config(format!(
                    "previous request-signing key {i}: the certificate chain is empty"
                ))
            })?;
            if leaves.contains(&leaf) {
                return Err(Error::Config(format!(
                    "previous request-signing key {i}: its chain leaf duplicates the current or an earlier previous chain — a flow could not be matched to one generation"
                )));
            }
            leaves.push(leaf);
        }
        self.previous_signers = previous
            .into_iter()
            .map(|(signer, chain)| (Arc::new(signer) as Arc<dyn kryptering::Signer>, chain))
            .collect();
        Ok(self)
    }

    /// The signing pair a stored flow's request object belongs to: the
    /// generation whose chain leaf matches the stored JAR's `x5c` leaf.
    /// A stored JAR this backend did not build carries no `x5c`; the
    /// current pair re-signs it (and embeds the current chain), matching
    /// the pre-rotation behavior.
    fn signer_generation_for(&self, jar: &str) -> Result<(&dyn kryptering::Signer, &[Vec<u8>])> {
        let leaf =
            oid4vp::request_object_chain_leaf(jar).map_err(|e| Error::BadRequest(e.to_string()))?;
        let Some(leaf) = leaf else {
            return Ok((&*self.signer, &self.chain_der));
        };
        if self.chain_der.first().is_some_and(|der| *der == leaf) {
            return Ok((&*self.signer, &self.chain_der));
        }
        for (signer, chain) in &self.previous_signers {
            if chain.first().is_some_and(|der| *der == leaf) {
                return Ok((&**signer, chain));
            }
        }
        Err(Error::BadRequest(
            "the flow's request object matches no active request-signing key generation — its rotation window has passed".into(),
        ))
    }

    fn flow_id_from_path(&self, ctx: &Context, prefix: &str) -> Result<String> {
        let want = format!("{}/{}/", self.name, prefix);
        let id = ctx
            .path()
            .strip_prefix(&want)
            .ok_or_else(|| Error::BadRequest("path".into()))?;
        if id.len() < 16
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::BadRequest("flow id".into()));
        }
        Ok(id.to_owned())
    }

    /// The bare web origin (`scheme://host`) of an absolute URL — the
    /// issuer value of the AS metadata: RFC 8414 §3.1 serves the metadata
    /// at the issuer's origin.
    fn origin_of(url: &str) -> String {
        url.split_once("://")
            .map(|(scheme, rest)| {
                let host = rest.split('/').next().unwrap_or(rest);
                format!("{scheme}://{host}")
            })
            .unwrap_or_else(|| url.to_owned())
    }

    /// Append one verified credential's claims to the result. Each pointer is
    /// resolved against this credential's own claims, and a matched value
    /// becomes an additional value of the attribute. The subject is set by the
    /// first credential that carries the subject pointer.
    fn merge_attributes(
        claims_root: &Value,
        data: &mut InternalData,
        attribute_map: &BTreeMap<String, String>,
        subject_pointer: &str,
    ) -> std::result::Result<(), String> {
        let scalar_one = |v: &Value| -> std::result::Result<String, String> {
            match v {
                Value::String(s) => Ok(s.clone()),
                Value::Bool(_) | Value::Number(_) => Ok(v.to_string()),
                _ => Err("attribute_not_scalar".into()),
            }
        };
        let scalar = |v: &Value| -> std::result::Result<Vec<String>, String> {
            match v {
                Value::String(s) => Ok(vec![s.clone()]),
                Value::Bool(_) | Value::Number(_) => Ok(vec![v.to_string()]),
                Value::Array(a) => a.iter().map(&scalar_one).collect(),
                _ => Err("attribute_not_scalar".into()),
            }
        };
        // Missing mapped claims are absent attributes, not errors; the DCQL query decides what is required.
        for (internal, ptr) in attribute_map {
            if let Some(v) = claims_root.pointer(ptr) {
                data.attributes
                    .entry(internal.clone())
                    .or_default()
                    .extend(scalar(v)?);
            }
        }
        if data.subject_id.is_none() {
            if let Some(v) = claims_root.pointer(subject_pointer) {
                data.subject_id = Some(scalar_one(v)?);
            }
        }
        Ok(())
    }

    /// The completion event for a response that never got past the store
    /// claim: the claim's own cost is the whole story, later steps are zero,
    /// and the flow is never finalized (the claim was not acquired).
    fn claim_refusal(
        id: &str,
        code: &str,
        started: std::time::Instant,
        timings: &ResponseTimings,
        response: Response,
    ) -> Response {
        tracing::info!(
            flow = %id,
            result = code,
            total_ms = elapsed_ms(started),
            claim_ms = timings.claim_ms,
            admission_ms = timings.admission_ms,
            unseal_ms = timings.unseal_ms,
            crypto_ms = timings.crypto_ms,
            trust_ms = timings.trust_ms,
            status_ms = timings.status_ms,
            status_fetch_ms = timings.status_fetch_ms,
            finalize_ms = timings.finalize_ms,
            "wallet response processed"
        );
        response
    }

    async fn finish_response(
        &self,
        id: &str,
        claim_id: &str,
        outcome: TerminalOutcome,
        response: Response,
    ) -> Result<(Response, FinalizeOutcome)> {
        // The Response Code (issue #84, OpenID4VP §14.2) is minted with the
        // done result and persists with it: only the requester the wallet
        // hands it to — the starting browser, through the answer's
        // `redirect_uri` — can complete. Failures mint nothing (their page
        // carries no credential material).
        let response_code = match &outcome {
            TerminalOutcome::Done(_) => Some(new_response_code()),
            TerminalOutcome::Failed { .. } => None,
        };
        match &outcome {
            TerminalOutcome::Done(_) => metrics()
                .delivered
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            TerminalOutcome::Failed { .. } => metrics()
                .refused
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        };
        metrics()
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        match self
            .store
            .finish(
                id,
                (self.clock)(),
                claim_id,
                outcome,
                response_code.as_deref(),
            )
            .await
        {
            Ok(FinishResult::Finished) => {
                // The wallet answer becomes the §14.2 redirect: the wallet
                // opens `redirect_uri` in the starting browser (the DC API
                // SDK hands it to the page that drove the exchange), and
                // the browser presents the code at `/complete`. The empty
                // object answer never bound anything — it is what let a
                // flow's cookie alone collect whoever presented.
                // #147: the direct-post answer carries a one-time code
                // in a URL — it must not be cached in the browser's
                // history or any intermediary, and it must not leak via
                // a Referrer header.
                let response = match response_code {
                    Some(code) => Response::json(&serde_json::json!({
                        "redirect_uri": format!("{}/complete?response_code={code}", self.module_base),
                    }))?
                        .with_header("cache-control", "no-store")
                        .with_header("referrer-policy", "no-referrer"),
                    None => response,
                };
                Ok((response, FinalizeOutcome::Persisted))
            }
            Ok(FinishResult::Conflict) => Ok((
                Response::text(409, "flow completion conflict"),
                FinalizeOutcome::Conflict,
            )),
            Err(e) => {
                tracing::error!(error = %e, flow = %id, "flow store finish failed");
                Ok((
                    Response::text(503, "flow store unavailable"),
                    FinalizeOutcome::StoreError,
                ))
            }
        }
    }

    /// Seconds reserved at the end of every lease for the single terminal
    /// write; the stores never take longer ([`FLOW_STORE_WRITE_BOUND_SECS`]).
    const FINALIZE_RESERVE_SECS: i64 = FLOW_STORE_WRITE_BOUND_SECS;

    /// The monotonic processing budget in seconds: the configured deadline,
    /// never taking more of the lease than leaves room for the terminal
    /// write. Zero or negative when the claim's safe window is exhausted.
    fn processing_budget(deadline_secs: i64, lease_until: i64, now: i64) -> i64 {
        let remaining = lease_until.saturating_sub(now);
        deadline_secs.min(remaining.saturating_sub(Self::FINALIZE_RESERVE_SECS))
    }

    /// The deadline refusal every expired budget converges on.
    fn deadline_decision() -> Result<Decision> {
        Decision::failed(
            "processing_deadline",
            Response::text(504, "processing deadline exceeded"),
        )
    }

    /// A status-list check refusal: the stable machine `code` for the API and
    /// logs, plus a human-readable `description` — the underlying reason, not
    /// the code repeated — for the verifier's result page and the wallet.
    async fn check_status(
        &self,
        reference: Option<&siros_verifier_core::sdjwt::StatusRef>,
        now: i64,
        status_fetch_ms: &mut u64,
        trust_ms: &mut u64,
    ) -> std::result::Result<(), StatusListRefusal> {
        let Some(reference) = reference else {
            return Ok(());
        };
        let Some(client) = &self.status_list_client else {
            return Err(StatusListRefusal {
                code: "status_list_unavailable",
                status: 503,
                description: "this verifier has no status list endpoint configured".into(),
            });
        };
        let _fetch_timer = StepTimer::start(status_fetch_ms);
        let token = client.fetch(&reference.uri).await.map_err(|e| {
            // The URI (which may carry a per-credential identifier) belongs in
            // the operator's log, never in a client-visible description.
            tracing::warn!(error = %e, uri = %reference.uri, "status list fetch failed");
            StatusListRefusal {
                code: "status_list_unavailable",
                status: 503,
                description: "the credential's status list could not be fetched".into(),
            }
        })?;
        drop(_fetch_timer);
        let resolver = StatusListKeyResolver {
            source: self.cfg.status_list_key_source,
        };
        let token =
            siros_verifier_core::status_list::verify_token(&token, &reference.uri, &resolver, now)
                .map_err(|e| {
                    tracing::warn!(error = %e, "status list token rejected");
                    StatusListRefusal {
                        code: "invalid_status_list",
                        status: 400,
                        description: status_list_reason(&e),
                    }
                })?;
        let status =
            siros_verifier_core::status_list::status_at(&token, reference).map_err(|e| {
                tracing::warn!(error = %e, "status list status lookup failed");
                StatusListRefusal {
                    code: "invalid_status_list",
                    status: 400,
                    description: status_list_reason(&e),
                }
            })?;
        // The status-list signer's query is the TSL shape (issue #81): the
        // token's `iss` names the list, not the signer, so the constructor
        // binds nothing here — the signer's own certificate policy is
        // go-trust's role policy (go-trust #270).
        let query = TrustQuery::for_status_list_signer(&token.issuer);
        // The signer's trust evaluation is a PDP round-trip like every
        // other: it accumulates into trust_ms as well, or a slow go-trust
        // hides inside status_ms and the trust total understates it.
        let _signer_trust_timer = StepTimer::start(trust_ms);
        let permitted = self.gate.permits(&query.to_authzen(), now).await;
        drop(_signer_trust_timer);
        match permitted {
            Ok(true) => {}
            Ok(false) => {
                return Err(StatusListRefusal {
                    code: "status_list_signer_not_trusted",
                    status: 403,
                    description:
                        "the status list's signer is not trusted to sign status lists here".into(),
                })
            }
            Err(e) => {
                tracing::warn!(error = %e, "status list signer trust evaluation failed");
                return Err(StatusListRefusal {
                    code: "trust_unavailable",
                    status: 503,
                    description:
                        "the trust service could not be reached to evaluate the status list signer"
                            .into(),
                });
            }
        }
        if status != 0 {
            return Err(StatusListRefusal {
                code: "credential_revoked",
                status: 403,
                description: "the credential is revoked".into(),
            });
        }
        Ok(())
    }

    async fn on_wallet_response(&self, ctx: &mut Context) -> Result<Response> {
        let id = self.flow_id_from_path(ctx, "response")?;
        if ctx.request.method != "POST" {
            return Ok(Response::text(405, "method not allowed"));
        }
        let now = (self.clock)();
        let claim_id = new_flow_id();
        let claim_started = std::time::Instant::now();
        // The timings exist BEFORE the claim: a slow claim that fails is a
        // latency story too, and its refusal emits the same completion
        // event with the claim's own cost and every later step at zero.
        let mut timings = ResponseTimings::default();
        let _claim_timer = StepTimer::start(&mut timings.claim_ms);
        let flow = match self
            .store
            .claim(&id, now, &claim_id, self.cfg.processing_lease_secs)
            .await
        {
            Ok(ClaimResult::Claimed(flow)) => {
                drop(_claim_timer);
                metrics()
                    .in_flight
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                *flow
            }
            Ok(ClaimResult::Unknown) => {
                drop(_claim_timer);
                return Ok(Self::claim_refusal(
                    &id,
                    "unknown_flow",
                    claim_started,
                    &timings,
                    Response::text(404, "unknown flow"),
                ));
            }
            Ok(ClaimResult::Expired) => {
                drop(_claim_timer);
                return Ok(Self::claim_refusal(
                    &id,
                    "expired_flow",
                    claim_started,
                    &timings,
                    Response::text(400, "expired flow"),
                ));
            }
            Ok(ClaimResult::Replay) => {
                drop(_claim_timer);
                return Ok(Self::claim_refusal(
                    &id,
                    "duplicate_response",
                    claim_started,
                    &timings,
                    Response::text(409, "response already received"),
                ));
            }
            Err(e) => {
                drop(_claim_timer);
                tracing::error!(error = %e, flow = %id, "flow store claim failed");
                return Ok(Self::claim_refusal(
                    &id,
                    "claim_store_error",
                    claim_started,
                    &timings,
                    Response::text(503, "flow store unavailable"),
                ));
            }
        };
        // The budget never takes more of the lease than leaves room to
        // persist the terminal outcome while this claim is still held; a
        // stalled PDP or status endpoint cannot hang a presentation.
        let lease_until = flow.lease_until;
        // The budget never takes more of the lease than leaves room for the
        // terminal write; an exhausted window (budget <= 0) is finalized
        // without polling: the first poll of the ZKP path would already
        // reach trust evaluation and native verification.
        let budget = Self::processing_budget(
            self.cfg.processing_deadline_secs,
            lease_until,
            (self.clock)(),
        );
        let started = std::time::Instant::now();
        let deadline = std::time::Duration::from_secs(budget.max(0) as u64);
        let decided = if budget <= 0 {
            Self::deadline_decision()?
        } else {
            match tokio::time::timeout(
                deadline,
                self.process_claim(ctx, id.clone(), now, flow, &mut timings),
            )
            .await
            {
                Ok(decided) => decided?,
                Err(_) => Self::deadline_decision()?,
            }
        };
        // A synchronous verification overrun can complete the decision after
        // the budget passed; such a decision is never accepted.
        let decision = if started.elapsed() > deadline {
            Self::deadline_decision()?
        } else {
            decided
        };
        // The lease guard: a decision is persisted only while the claim
        // still owns its safe window.
        let decision = if (self.clock)() + Self::FINALIZE_RESERVE_SECS >= lease_until {
            Self::deadline_decision()?
        } else {
            decision
        };
        // Single bounded terminal write, outside the cancellable verification
        // phase: a cancelled verification can never replace or duplicate a
        // committed terminal outcome.
        let decision_code = match &decision.outcome {
            TerminalOutcome::Done(_) => "ok".to_owned(),
            TerminalOutcome::Failed { code, .. } => code.clone(),
        };
        if let Some(audit) = &self.audit {
            audit.vp_outcome(
                &id,
                matches!(&decision.outcome, TerminalOutcome::Done(_)),
                &decision_code,
            );
        }
        let finalize_started = std::time::Instant::now();
        let finished = self
            .finish_response(&id, &claim_id, decision.outcome, decision.response)
            .await;
        timings.finalize_ms = elapsed_ms(finalize_started);
        // The logged result is what the WALLET actually received: the
        // decision's own code when the outcome persisted, the finalization
        // failure when the terminal write replaced it.
        let result_code = match &finished {
            Ok((_, FinalizeOutcome::Persisted)) => decision_code,
            Ok((_, FinalizeOutcome::Conflict)) => "finalize_conflict".to_owned(),
            Ok((_, FinalizeOutcome::StoreError)) => "finalize_store_error".to_owned(),
            Err(_) => "finalize_error".to_owned(),
        };
        // One line per presentation, with the full step split: the drill
        // logs answer "where did the time go" without any extra tooling.
        // The total spans the whole POST, the store claim included — the
        // wallet waits for that too. (`started`, the deadline clock, is
        // unchanged: the budget governs verification, not the claim.)
        tracing::info!(
            flow = %id,
            result = result_code,
            total_ms = elapsed_ms(claim_started),
            claim_ms = timings.claim_ms,
            admission_ms = timings.admission_ms,
            unseal_ms = timings.unseal_ms,
            crypto_ms = timings.crypto_ms,
            trust_ms = timings.trust_ms,
            status_ms = timings.status_ms,
            status_fetch_ms = timings.status_fetch_ms,
            finalize_ms = timings.finalize_ms,
            "wallet response processed"
        );
        finished.map(|(response, _)| response)
    }

    /// Decide the terminal outcome for one claimed wallet response without
    /// touching the store. The caller bounds the whole step with the
    /// processing budget and performs the single terminal write.
    async fn process_claim(
        &self,
        ctx: &mut Context,
        id: String,
        now: i64,
        flow: Flow,
        timings: &mut ResponseTimings,
    ) -> Result<Decision> {
        let Flow {
            sealed_session,
            requester,
            attribute_map,
            subject_pointer,
            ..
        } = flow;
        // One verification admission per response, held for the whole
        // pipeline (crypto, trust, status, mapping — every format including
        // ZKP): a caller whose budget expires while queued is dropped before
        // any work starts, and the permit is released when its future drops,
        // so sustained overload cannot accumulate unbounded verification
        // work. The millisecond crypto job a dropped caller leaves on the
        // blocking pool is bounded by that pool.
        let _admission_timer = StepTimer::start(&mut timings.admission_ms);
        let _admission = match self.verification_permits.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        drop(_admission_timer);
        let _unseal_timer = StepTimer::start(&mut timings.unseal_ms);
        let session = match self.sealer.unseal(&sealed_session, id.as_bytes()) {
            Ok(s) => s,
            Err(e) => {
                return Decision::failed(
                    e.code(),
                    Response::text(500, "stored session cannot be opened"),
                );
            }
        };
        drop(_unseal_timer);
        // The invocation kind for the result's default `acr` (issue #84) —
        // captured here, before the session moves into the blocking task.
        let dc_api = session.dc_api_origin.is_some();
        // RFC 6749 section 3.1 prohibits repeated request/response parameters.
        // The HTTP adapter preserves form pairs so this boundary must not
        // silently accept a last-write-wins interpretation.
        if ctx
            .request
            .form_pairs
            .iter()
            .filter(|(name, _)| name == "response")
            .count()
            > 1
        {
            return Decision::failed(
                "duplicate_response",
                Response::text(400, "duplicate response"),
            );
        }
        let Some(jwe) = ctx.request.form.get("response").cloned() else {
            return Decision::failed("missing_response", Response::text(400, "missing response"));
        };
        if is_zkp_query(&session.dcql_query) {
            let Some(z) = &self.zkp else {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            };
            // The handler times its own phases: decrypt/parse and the
            // native verification land in crypto_ms, the trust evaluations
            // in trust_ms - a slow PDP must not read as slow proof
            // verification.
            return self
                .on_zkp_response(&id, z, &session, &jwe, requester, now, timings)
                .await;
        }
        // Synchronous cryptographic verification runs on the blocking pool so
        // it cannot stall the async workers polling other requests. Its
        // permit moves into the job and is held until the job finishes —
        // even a caller-abandoned job keeps its slot, so neither the
        // running set nor the pool's queue can exceed the cap.
        // The guard spans the blocking-pool acquire AND the verification
        // job, and records through its DROP: an expensive verification that
        // fails still shows its cost, and a cancellation still shows where
        // the budget went.
        let _crypto_timer = StepTimer::start(&mut timings.crypto_ms);
        let crypto_permit = match self.crypto_permits.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        // The envelope opens ONCE, on the semaphore-bounded blocking pool:
        // the open is the same class of cryptographic work as the
        // verification, and the opened value feeds both the issuer-key
        // discovery below and the verification itself. The permit travels
        // through the open task and into the verification task, so the
        // whole open -> discover -> verify span stays bounded by one slot.
        let opened_task = {
            let session = session.clone();
            let jwe = jwe.clone();
            tokio::task::spawn_blocking(move || {
                let opened = oid4vp::open_response(&session, &jwe, now)?;
                // The raw vp_token (SD-JWT~KB), logged for the identity
                // assertion handoff — the flow's outcome data is sealed,
                // but the assertion needs the exact wire string.
                // #135: the raw token is NOT logged — the presentation's
                // claims and the KB-JWT are bearer material, and an
                // attacker holding a live request URI could have
                // arbitrary text persisted at INFO regardless of later
                // rejection. The byte count is the only telemetry.
                tracing::info!(
                    token_bytes = opened.vp_token_text().len(),
                    "vp_token received"
                );
                // Only a response that passed the shape check (now inside
                // open_response itself) reaches the discovery hints; the
                // hints are budget-checked whole — over budget refuses the
                // response, never truncates the resolver input.
                let hints = issuer_jwks_hints_bounded(&opened.vp_token_text())
                    .map_err(siros_verifier_core::Error::Policy)?;
                let raw_token = opened.vp_token_text().to_owned();
                Ok::<_, siros_verifier_core::Error>((opened, hints, raw_token, crypto_permit))
            })
        };
        let (opened, hints, raw_token, crypto_permit) = match opened_task.await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                return Decision::failed(e.code(), Response::text(400, "invalid response"));
            }
            Err(_) => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        // The JWT-VC (non-HAIP) issuer profile: an SD-JWT whose header names
        // its signing key by `kid` only, the key published in the issuer's
        // JWKS (`.well-known/jwt-vc-issuer` -> `jwks_uri`). The format layer
        // stays sans-IO, so the keys are fetched here — once per response,
        // in the async context, still under the same permit and timer — and
        // handed to the verification as a preloaded resolver. The token's
        // own carrier still decides: an x5c header never consults the
        // preloaded keys, and a fetch failure preloads nothing, so a
        // kid-profile token then fails closed with the missing-key error
        // rather than skipping its verification.
        #[cfg(feature = "http")]
        let issuer_keys = fetch_issuer_jwks(hints).await;
        #[cfg(not(feature = "http"))]
        let issuer_keys = siros_verifier_core::sdjwt::IssuerJwksPreloaded::default();
        let verified = match tokio::task::spawn_blocking(move || {
            let _held = crypto_permit;
            oid4vp::process_opened_response(&session, opened, now, &issuer_keys)
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                return Decision::failed(e.code(), Response::text(400, "invalid response"));
            }
            Err(_) => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        drop(_crypto_timer);
        // Every presented credential's issuer must be trusted; a single denial fails the flow.
        if verified.is_empty() {
            return Decision::failed("no_presentation", Response::text(400, "no presentation"));
        }
        // One result carries every verified document: the first credential names the
        // issuer, and each credential's mapped claims are appended in query order.
        // The issuer identity is the BOUND one (issue #81): derived from
        // the validated leaf, never raw iss — and its derivation here
        // refuses first (an unbound issuer never reaches the result).
        let issuer_id = match verified[0].verified.issuer_id() {
            Ok(id) => id,
            Err(e) => {
                return Decision::failed(e.code(), Response::text(400, "issuer not bound"));
            }
        };
        let mut data =
            InternalData {
                auth_info: AuthenticationInformation {
                    // The configured class wins; otherwise the invocation kind
                    // (issue #84) tells the RP how the result was obtained.
                    auth_class_ref: self.cfg.auth_class_ref.clone().or_else(|| {
                        Some(if dc_api { ACR_DC_API } else { ACR_LINK_BOUND }.to_owned())
                    }),
                    issuer: Some(issuer_id),
                    ..Default::default()
                },
                ..Default::default()
            };
        data.requester = requester.clone();
        for p in &verified {
            // The query refuses an unbound issuer here (issue #81's
            // derivation) — before go-trust is ever consulted.
            let q = match p.verified.trust_query(
                &self.cfg.role,
                &self.cfg.mdoc_role,
                self.cfg.credential_issuer_action.as_deref(),
            ) {
                Ok(query) => query.to_authzen(),
                Err(e) => {
                    return Decision::failed(e.code(), Response::text(400, "issuer not bound"));
                }
            };
            let _trust_timer = StepTimer::start(&mut timings.trust_ms);
            let permitted = self.gate.permits(&q, now).await;
            drop(_trust_timer);
            match permitted {
                Ok(true) => {}
                Ok(false) => {
                    return Decision::failed(
                        "issuer_not_trusted",
                        Response::text(403, "issuer not trusted"),
                    );
                }
                Err(e) => {
                    tracing::error!(error = %e, "trust evaluation failed");
                    return Decision::failed(
                        "trust_unavailable",
                        Response::text(503, "trust evaluation unavailable"),
                    );
                }
            }
            // The revocation check (the German guidelines' V-19/V-20):
            // BOTH credential formats carry a Token Status List
            // reference — the SD-JWT's status.status_list and the mdoc
            // MSO's status.status_list — and both flow through the same
            // pipeline: fetch, verify against the revocation service's
            // trust anchor, evaluate the bit at idx. Fail closed.
            let status_ref = match &p.verified {
                oid4vp::VerifiedCredential::SdJwt(credential) => credential.status.as_ref(),
                oid4vp::VerifiedCredential::Mdoc(verified) => verified.status.as_ref(),
            };
            if status_ref.is_some() {
                let _status_timer = StepTimer::start(&mut timings.status_ms);
                let status_result = self
                    .check_status(
                        status_ref,
                        now,
                        &mut timings.status_fetch_ms,
                        &mut timings.trust_ms,
                    )
                    .await;
                drop(_status_timer);
                if let Err(refusal) = status_result {
                    return Decision::failed(
                        refusal.code,
                        Response::text(refusal.status, &refusal.description),
                    );
                }
            }
            let claims = match p.verified.claims() {
                Ok(claims) => claims,
                Err(_) => {
                    return Decision::failed(
                        "claims_unavailable",
                        Response::text(422, "cannot read claims"),
                    );
                }
            };
            let claims_root = Value::Object(claims);
            if let Err(code) =
                Self::merge_attributes(&claims_root, &mut data, &attribute_map, &subject_pointer)
            {
                return Decision::failed(&code, Response::text(422, "cannot map attributes"));
            }
            // V4 (TS12): the verified transaction-binding evidence reaches
            // the relying party — the PSD2 traceability record. The KB's
            // jti, response_mode, and amr are the authentication evidence
            // the RP must see alongside the mapped claims.
            if let oid4vp::VerifiedCredential::SdJwt(sdjwt_verified) = &p.verified {
                if let Some(binding) = &sdjwt_verified.transaction_binding {
                    data.attributes
                        .entry("transaction_jti".into())
                        .or_default()
                        .push(binding.jti.clone());
                    data.attributes
                        .entry("transaction_response_mode".into())
                        .or_default()
                        .push(binding.response_mode.clone());
                    let amr = binding.amr.join(" ");
                    data.attributes
                        .entry("transaction_amr".into())
                        .or_default()
                        .push(amr);
                }
            }
        }
        if data.subject_id.is_none() {
            return Decision::failed(
                "subject_claim_missing",
                Response::text(422, "cannot map attributes"),
            );
        }
        let sealed_result = match self
            .sealer
            .seal_json(&data, format!("result:{id}").as_bytes())
        {
            Ok(result) => result,
            Err(e) => {
                return Decision::failed(e.code(), Response::text(500, "result cannot be sealed"));
            }
        };
        // The WMP relay leg's input: the verified-outcome event carries
        // the process context and the raw tokens — the relay's PDP
        // evaluation consumes it downstream. The session's invocation
        // kind is what the flow was opened as; the requester is the
        // flow's requester.
        self.emit_outcome(VerifiedOutcomeEvent {
            // #138: the invocation kind comes from the sealed session —
            // a DC API outcome must say dc-api, or a PDP permitting QR
            // relay but denying DC API relay would permit the wrong leg.
            flow_kind: if dc_api { "dc-api" } else { "qr" }.to_owned(),
            requester: requester.clone().unwrap_or_default(),
            credential_types: verified
                .iter()
                .map(|p| p.verified.vct().to_owned())
                .collect(),
            vp_tokens: vec![raw_token],
        });
        Decision::done(sealed_result)
    }

    #[allow(clippy::too_many_arguments)] // the signature mirrors the response's own shape
    async fn on_zkp_response(
        &self,
        id: &str,
        z: &ZkpMode,
        session: &oid4vp::Session,
        jwe: &str,
        requester: Option<String>,
        now: i64,
        timings: &mut ResponseTimings,
    ) -> Result<Decision> {
        // Phase one - decrypt, parse, exchange setup - is crypto; the trust
        // loop below is the PDP round-trip, and the native finish after it
        // is crypto again. Timing them apart keeps a slow trust endpoint
        // from reading as slow proof verification.
        let _phase_one_timer = StepTimer::start(&mut timings.crypto_ms);
        let opened = match oid4vp::open_response(session, jwe, now) {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(code = e.code(), error = %e, token_bytes = jwe.len(), "zkp response envelope rejected");
                return Decision::failed(e.code(), Response::text(400, "invalid response"));
            }
        };
        let Some(profile) = z.profile_for_query(&session.dcql_query) else {
            return Decision::failed("verifier_error", Response::text(500, "verifier error"));
        };
        let thumbprint =
            match jose_rs::jwk::thumbprint::thumbprint_sha256(&session.enc_key.to_public_jwk())
                .and_then(|encoded| jose_rs::base64url::decode(&encoded))
            {
                Ok(t) => t,
                Err(_) => {
                    return Decision::failed(
                        "verifier_error",
                        Response::text(500, "verifier error"),
                    );
                }
            };
        let channel = match (
            session.response_mode.as_str(),
            session.dc_api_origin.as_deref(),
        ) {
            ("direct_post.jwt", None) => Channel::Redirect {
                client_id: session.client_id.clone(),
                response_uri: session.response_uri.clone(),
                encrypted: true,
            },
            ("dc_api.jwt", Some(origin)) => Channel::DcApi {
                origin: origin.to_owned(),
            },
            _ => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        let exchange = Exchange {
            plan: &profile.plan,
            channel: &channel,
            nonce: &session.nonce,
            reader_thumbprint: Some(&thumbprint),
            verifier_id: &z.cfg.verifier_id,
            now,
        };
        let pending = match z.verifier.begin(&exchange, &opened.vp_token_text()) {
            Ok(p) => p,
            Err(e) => return self.zkp_failure(&e),
        };
        drop(_phase_one_timer);
        let mut verdicts = Vec::new();
        for queries in pending.trust_queries() {
            let mut per = Vec::with_capacity(queries.len());
            for q in queries {
                let _now_timer = StepTimer::start(&mut timings.trust_ms);
                let now_ok = self.gate.permits(&q.now.to_authzen(), now).await;
                drop(_now_timer);
                let at_expiry = match &q.at_expiry {
                    Some(x) => {
                        let _expiry_timer = StepTimer::start(&mut timings.trust_ms);
                        let permitted = self.gate.permits(&x.to_authzen(), now).await;
                        drop(_expiry_timer);
                        Some(permitted)
                    }
                    None => None,
                };
                match (now_ok, at_expiry) {
                    (Ok(trusted_now), None) => {
                        per.push(siros_verifier_core::issuer_set::MemberVerdict {
                            trusted_now,
                            trusted_at_expiry: None,
                        })
                    }
                    (Ok(trusted_now), Some(Ok(at))) => {
                        per.push(siros_verifier_core::issuer_set::MemberVerdict {
                            trusted_now,
                            trusted_at_expiry: Some(at),
                        })
                    }
                    _ => {
                        return Decision::failed(
                            "trust_unavailable",
                            Response::text(503, "trust evaluation unavailable"),
                        );
                    }
                }
            }
            verdicts.push(per);
        }
        // Native proof verification is the heaviest cryptographic work this
        // adapter does (a Longfellow proof is hundreds of KiB). It runs on
        // the blocking pool under the same crypto admission as the
        // SD-JWT/mdoc core below, so it cannot stall the async workers
        // polling other requests; the permit moves into the job and is held
        // until the job finishes, so even a caller-abandoned job keeps its
        // slot and neither the running set nor the pool's queue can exceed
        // the cap. The bounded parse and decrypt of phase one stay inline:
        // they make no native calls and are already bounded by the body
        // limits.
        let _native_timer = StepTimer::start(&mut timings.crypto_ms);
        let crypto_permit = match self.crypto_permits.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        let verified = match tokio::task::spawn_blocking(move || {
            let _held_zkp_crypto = crypto_permit;
            pending.finish(&verdicts)
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return self.zkp_failure(&e),
            Err(_) => {
                return Decision::failed("verifier_error", Response::text(500, "verifier error"));
            }
        };
        drop(_native_timer);
        let Some(first) = verified.first() else {
            return Decision::failed("no_presentation", Response::text(400, "no presentation"));
        };
        let zkp_system_id = first.system_id.clone();
        let mut data =
            match self.map_zkp(z, profile, first, matches!(channel, Channel::DcApi { .. })) {
                Ok(d) => d,
                Err(code) => {
                    return Decision::failed(&code, Response::text(422, "cannot map attributes"));
                }
            };
        data.requester = requester.clone();
        let sealed_result = match self
            .sealer
            .seal_json(&data, format!("result:{id}").as_bytes())
        {
            Ok(result) => result,
            Err(e) => {
                return Decision::failed(e.code(), Response::text(500, "result cannot be sealed"));
            }
        };
        // The ZKP outcome event: the proof itself is never consigned
        // raw (it is not a transferable credential token); the relay
        // policy may still act on the verified outcome's context.
        self.emit_outcome(VerifiedOutcomeEvent {
            flow_kind: if matches!(channel, Channel::DcApi { .. }) {
                "dc-api"
            } else {
                "qr"
            }
            .to_owned(),
            requester: requester.clone().unwrap_or_default(),
            credential_types: vec![format!("zkp:{}", zkp_system_id)],
            vp_tokens: Vec::new(),
        });
        Decision::done(sealed_result)
    }

    fn map_zkp(
        &self,
        z: &ZkpMode,
        profile: &ZkpProfile,
        presentation: &VerifiedPresentation,
        dc_api: bool,
    ) -> std::result::Result<InternalData, String> {
        use base64::Engine;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut data =
            InternalData {
                auth_info: AuthenticationInformation {
                    // The configured class wins; otherwise the invocation kind
                    // (issue #84) — the ZKP path mirrors the core path's.
                    auth_class_ref: z.cfg.auth_class_ref.clone().or_else(|| {
                        Some(if dc_api { ACR_DC_API } else { ACR_LINK_BOUND }.to_owned())
                    }),
                    issuer: Some(format!(
                        "zkp:{}:{}",
                        presentation.system_id, presentation.issuer_key_thumbprint
                    )),
                    ..Default::default()
                },
                subject_type: SubjectType::Pairwise,
                ..Default::default()
            };
        for (name, handle) in &profile.cfg.attribute_map {
            if let Some(pseudonym) = presentation.pseudonyms.get(handle) {
                data.attributes
                    .insert(name.clone(), vec![encode(pseudonym)]);
            } else if presentation.satisfied.contains(handle) {
                data.attributes.insert(name.clone(), vec!["true".into()]);
            }
        }
        let subject = presentation
            .pseudonyms
            .get(&profile.cfg.subject_handle)
            .ok_or_else(|| "no_pseudonym_for_handle".to_owned())?;
        data.subject_id = Some(encode(subject));
        Ok(data)
    }

    fn zkp_failure(&self, e: &ZkpError) -> Result<Decision> {
        match e {
            // The refusal's `detail` is the human-readable reason; it rides
            // the wallet-facing body (Decision::failed builds the
            // `{"error", "error_description"}` JSON from it), the persisted
            // failure description, and the result page. Passing a
            // pre-serialized JSON body here would wrap it twice — the wallet
            // would see escaped JSON and the page raw, truncated JSON.
            ZkpError::Refused { code, detail } => {
                Decision::failed(code, Response::text(400, detail))
            }
            ZkpError::Fault(_) => {
                Decision::failed("verifier_error", Response::text(500, "verifier error"))
            }
        }
    }

    async fn status(&self, ctx: &Context) -> Result<BackendAction> {
        let id = ctx
            .state
            .get_str(NS, FLOW_KEY)
            .ok_or_else(|| Error::Authn("no_flow".into()))?;
        let now = (self.clock)();
        let flow = match self.store.get(&id, now).await {
            Ok(flow) => flow,
            Err(e) => {
                tracing::error!(error = %e, flow = %id, "flow store get failed");
                return Ok(BackendAction::Respond(Response::text(
                    503,
                    "flow store unavailable",
                )));
            }
        };
        let Some(flow) = flow else {
            return Ok(BackendAction::Respond(Response::json(
                &serde_json::json!({"status": "unknown"}),
            )?));
        };
        let status = match &flow.outcome {
            _ if flow.expired(now) => "expired",
            Outcome::Pending | Outcome::Processing(_) => "pending",
            Outcome::Failed(_) => "failed",
            Outcome::Done(_) => "done",
            Outcome::Collected => "unknown",
        };
        let mut body = serde_json::json!({
            "status": status,
            "complete_uri": format!("{}/complete", self.module_base),
        });
        // The bounded, client-safe failure reason for the result page —
        // the browser polls this endpoint and renders the description.
        if !flow.failure_description.is_empty() {
            body["description"] = serde_json::json!(flow.failure_description);
        }
        Ok(BackendAction::Respond(Response::json(&body)?))
    }

    async fn complete(&self, ctx: &Context) -> Result<BackendAction> {
        // Only the browser that started the flow can collect the result.
        let id = ctx
            .state
            .get_str(NS, FLOW_KEY)
            .ok_or_else(|| Error::Authn("no_flow".into()))?;
        let now = (self.clock)();
        // The §14.2 Response Code the wallet's answer carried: the completion
        // is bound to the requester that presented it (issue #84).
        let presented = ctx.request.query.get("response_code").map(String::as_str);
        match self.store.collect(&id, now, presented).await {
            Ok(CollectResult::Unknown) => Err(Error::Authn("unknown_flow".into())),
            Ok(CollectResult::CodeMismatch) => {
                // A done flow the requester cannot bind: no code (the page
                // polling here before the wallet returns) or a wrong one (a
                // probe). The same page either way — no oracle — and the
                // flow stays untouched: the wallet's `redirect_uri` still
                // completes it.
                Ok(BackendAction::Respond(wallet_return_page()))
            }
            Ok(CollectResult::Pending) => {
                Ok(BackendAction::Respond(waiting_page(&self.module_base)))
            }
            Ok(CollectResult::Expired) => Err(Error::Authn("flow_expired".into())),
            Ok(CollectResult::Failed {
                code,
                description,
                browser_launched,
            }) => {
                // A flow the browser launched directly through the UI
                // renders the refusal's reason on the page — the browser
                // user sees why. An RP-initiated flow keeps the protocol
                // error, so the frontend returns the authorization error
                // and the original state to the waiting relying party; a
                // 200 page would leave the RP hanging. Legacy flows without
                // a description keep the bare authn error either way.
                if browser_launched && !description.is_empty() {
                    Ok(BackendAction::Respond(failure_page(&code, &description)))
                } else {
                    Err(Error::Authn(code))
                }
            }
            Ok(CollectResult::Done(sealed_result)) => {
                let data: InternalData = self
                    .sealer
                    .unseal_json(&sealed_result, format!("result:{id}").as_bytes())
                    .map_err(|e| {
                        Error::Internal(format!("stored result cannot be opened: {}", e.code()))
                    })?;
                Ok(BackendAction::AuthResponse(data))
            }
            Err(e) => {
                tracing::error!(error = %e, flow = %id, "flow store collect failed");
                Ok(BackendAction::Respond(Response::text(
                    503,
                    "flow store unavailable",
                )))
            }
        }
    }
}

fn pct(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn waiting_page(module_base: &str) -> Response {
    let body = format!(
        r#"<h1>Waiting for your wallet</h1>
<div class="siros-spinner" role="status" aria-label="Verification in progress"></div>
<p>This page will show the verified response or an error when the presentation finishes.</p>
<meta http-equiv="refresh" content="2;url={}/complete">"#,
        html_escape(module_base)
    );
    Response::html(ui::page("Waiting for your wallet", &body))
}

/// The §14.2 refusal page (issue #84): a done flow whose completion request
/// carried no Response Code — the browser polling `/complete` while the
/// wallet has not returned yet, or a fixation probe with the cookie alone.
/// The same page either way, and the flow is untouched: the wallet's
/// `redirect_uri` (the answer's) still completes it with the code.
fn wallet_return_page() -> Response {
    let body = r#"<h1>Return to the verifier from your wallet</h1>
<p>The presentation was received. Your wallet returns you here with the
response code that shows the sign-in.</p>
<p>Open the wallet you presented with and finish there.</p>
<p><a href="/">Start a new request</a></p>"#;
    Response::html(ui::page("Return to the verifier from your wallet", body))
}

/// The terminal failure page: the stable refusal code for support and logs,
/// and the human-readable reason the presentation was refused. Reached from
/// `/complete` after a refused wallet response. The retry link is the UI
/// frontend's root — the wallet backend registers only its protocol routes,
/// so the backend base itself is not a page.
fn failure_page(code: &str, description: &str) -> Response {
    let body = format!(
        r#"<h1>Presentation failed</h1>
<p class="siros-failure-description">{}</p>
<p><code>{}</code></p>
<p><a href="/">Start a new request</a></p>"#,
        html_escape(description),
        html_escape(code)
    );
    Response::html(ui::page("Presentation failed", &body))
}

fn qr_page(module_base: &str, link: &str) -> Result<Response> {
    let code = qrcode::QrCode::new(link.as_bytes())
        .map_err(|e| Error::Internal(format!("QR encoding failed: {e}")))?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(320, 320)
        .build();
    let body = format!(
        r#"<h1>Scan with your wallet</h1>
<p>Scan this QR code with the SIROS demo wallet. If the wallet is installed on this device, you can open the request directly.</p>
<div style="display:grid;place-items:center;background:white;padding:16px;border-radius:12px">{svg}</div>
<p><a href="{}">Open your wallet</a></p>
<p>This page checks for completion automatically.</p>
<meta http-equiv="refresh" content="3;url={}/complete">"#,
        ui::html_escape(link),
        ui::html_escape(module_base),
    );
    Ok(Response::html(ui::page("Scan with your wallet", &body)))
}

fn qr_svg(link: &str) -> Result<String> {
    let code = qrcode::QrCode::new(link.as_bytes())
        .map_err(|e| Error::Internal(format!("QR encoding failed: {e}")))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(320, 320)
        .build())
}

fn qr_response(module_base: &str, link: &str) -> Result<Response> {
    Response::json(&serde_json::json!({
        "authorization_request": link,
        "qr_code": qr_svg(link)?,
        "status_uri": format!("{module_base}/status"),
    }))
}

fn dc_api_response(module_base: &str, response_uri: &str, jar: &str) -> Result<Response> {
    Response::json(&serde_json::json!({
        "request": jar,
        "response_uri": response_uri,
        "status_uri": format!("{module_base}/status"),
        "complete_uri": format!("{module_base}/complete"),
    }))
}

fn random_master() -> [u8; 32] {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("OS randomness");
    key
}

fn new_flow_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("OS randomness");
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A fresh OpenID4VP §14.2 Response Code (issue #84): 256 bits of OS
/// randomness, URL-safe so it rides the `redirect_uri` query unescaped.
/// Minted once per presentation result and consumed once by the completing
/// browser — guessing is 2^-256 and a wrong guess refuses without consuming.
fn new_response_code() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS randomness");
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

#[async_trait]
impl Backend for VpBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn register_endpoints(&self) -> Vec<Route> {
        let id = "[A-Za-z0-9_-]{16,64}";
        vec![
            Route::new(&format!("{}/request/{id}", self.name), "request"),
            Route::new(&format!("{}/response/{id}", self.name), "response"),
            Route::exact(format!("{}/status", self.name), "status"),
            Route::exact(format!("{}/complete", self.name), "complete"),
            // The verifier-as-AS metadata well-knowns (RFC 8414 §3.1):
            // wallets resolve the verifier's authorization-server
            // metadata before fetching the request object — a 404 here
            // makes a wallet that requires it reject the armed request
            // at submit, before `/vp/request/<id>` is ever probed
            // (issue #116). The `openid-configuration` alias serves
            // the wallets that probe the OIDC-shaped path first.
            Route::exact(".well-known/oauth-authorization-server", "as_metadata"),
            Route::exact(".well-known/openid-configuration", "as_metadata"),
            // The request-signing keys' JWKS: the JWK of each retained
            // generation's leaf certificate, with its chain as `x5c`.
            Route::exact(".well-known/jwks.json", "jwks"),
        ]
    }

    async fn start_auth(&self, ctx: &mut Context, request: InternalData) -> Result<Response> {
        let now = (self.clock)();
        let id = new_flow_id();
        let scheme = request
            .attr_first(ui::SCHEME_ATTRIBUTE)
            .unwrap_or("openid4vp");
        if !matches!(scheme, "openid4vp" | "haip" | "haip-vp" | "mdoc-openid4vp") {
            return Err(Error::BadRequest("unsupported wallet URI scheme".into()));
        }
        let (dcql_query, attribute_map, subject_pointer) = request_profile(&request, &self.cfg)?;
        let zkp = if is_zkp_query(&dcql_query) {
            let mode = self.zkp.as_ref().ok_or_else(|| {
                Error::BadRequest("zkp_req is not configured for this backend".into())
            })?;
            if mode.profile_for_query(&dcql_query).is_none() {
                return Err(Error::BadRequest(
                    "only a configured zkp_req preset is supported".into(),
                ));
            }
            Some(mode)
        } else {
            None
        };
        let request_uri_method = self.cfg.request_uri_method.clone();
        let caller_nonce = request
            .attr_first("_siros_nonce")
            .filter(|n| !n.is_empty() && n.len() <= 256)
            .map(str::to_owned);
        let caller_client_id = request
            .attr_first("_siros_client_id")
            .filter(|c| !c.is_empty() && c.len() <= 256)
            .map(str::to_owned);
        let cfg = RequestConfig {
            response_encryption_curve: None,
            response_uri: format!("{}/response/{id}", self.module_base),
            dcql_query,
            ttl_secs: self.cfg.request_ttl_secs,
            vp_formats_supported: zkp.map(|z| z.vp_formats.clone()),
            client_id: zkp.map(|z| z.cfg.verifier_id.clone()),
            caller_nonce,
            caller_client_id,
            // The EAAP members from the backend config — increment 2's
            // wiring: the WRPRC (the fronted RP's registration certificate)
            // and the registrar dataset ride the armed request when the
            // deployment is an intermediary's; both absent otherwise (the
            // pre-EAAP shape).
            verifier_info: self.cfg.verifier_info.clone(),
            wrprc: self.cfg.wrprc.clone(),
            // TS12: the deployment's transaction-data entries ride the
            // armed request (config-provided; empty by default).
            transaction_data: self.cfg.transaction_data.clone(),
        };
        let dc_api = request.requester.as_deref() == Some(ui::DC_API_REQUESTER);
        let (jar, session) = if dc_api {
            let base = self
                .module_base
                .strip_suffix(&format!("/{}", self.name))
                .unwrap_or(&self.module_base);
            oid4vp::create_dc_api_request(
                &cfg,
                self.signer.as_ref(),
                self.signing_alg.as_str(),
                &self.chain_der,
                now,
                base,
            )
        } else {
            oid4vp::create_request(
                &cfg,
                self.signer.as_ref(),
                self.signing_alg.as_str(),
                &self.chain_der,
                now,
            )
        }
        .map_err(|e| Error::Internal(format!("request: {}: {}", e.code(), e)))?;
        let client_id = session.client_id.clone();
        let expires_at = session.expires_at;
        let sealed_session = self
            .sealer
            .seal(&session, id.as_bytes())
            .map_err(|e| Error::Internal(format!("session seal: {}", e.code())))?;
        let flow = Flow {
            id: id.clone(),
            schema_version: FLOW_SCHEMA_VERSION,
            jar: jar.clone(),
            sealed_session,
            expires_at,
            retain_until: expires_at.saturating_add(FLOW_RETENTION_GRACE_SECS),
            lease_until: 0,
            requester: request.requester.clone(),
            attribute_map,
            subject_pointer,
            outcome: Outcome::Pending,
            failure_description: String::new(),
            response_code: String::new(),
            // V-15 (issue #163): the request_uri is unconsumed at insert —
            // the first serve records the artifact.
            request_consumed: None,
        };
        if self.store.insert(flow, now).await.is_err() {
            return Ok(Response::text(503, "flow store unavailable"));
        }
        ctx.state.set_str(NS, FLOW_KEY, id.clone());
        let request_uri = format!("{}/request/{id}", self.module_base);
        let link = format!(
            "{scheme}://cb?client_id={}&request_uri={}&request_uri_method={request_uri_method}",
            pct(&client_id),
            pct(&request_uri)
        );
        if let Some(audit) = &self.audit {
            audit.vp_created(&id, crate::audit::credential_format(&cfg.dcql_query));
        }
        if dc_api {
            dc_api_response(&self.module_base, &cfg.response_uri, &jar)
        } else if request.requester.as_deref() == Some(ui::QR_REQUESTER) {
            qr_response(&self.module_base, &link)
        } else {
            qr_page(&self.module_base, &link)
        }
    }

    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<BackendAction> {
        match route_id {
            "request" => {
                let id = self.flow_id_from_path(ctx, "request")?;
                let now = (self.clock)();
                let flow = match self.store.get(&id, now).await {
                    Ok(flow) => flow,
                    Err(_) => {
                        return Ok(BackendAction::Respond(Response::text(
                            503,
                            "flow store unavailable",
                        )));
                    }
                };
                let Some(flow) = flow else {
                    return Err(Error::BadRequest("unknown flow".into()));
                };
                if !matches!(&flow.outcome, Outcome::Pending) {
                    return Err(Error::BadRequest("unknown flow".into()));
                }
                if flow.expired(now) {
                    return Err(Error::BadRequest("expired flow".into()));
                }
                if !matches!(ctx.request.method.as_str(), "GET" | "POST") {
                    return Ok(BackendAction::Respond(Response::text(
                        405,
                        "method not allowed",
                    )));
                }
                let mut jar = flow.jar;
                if ctx.request.method == "POST" {
                    let pair_count = if ctx.request.form_pairs.is_empty() {
                        ctx.request.form.len()
                    } else {
                        ctx.request.form_pairs.len()
                    };
                    let nonce = ctx.request.form.get("wallet_nonce").cloned();
                    if pair_count != 1 || nonce.is_none() {
                        let mut response = Response::json(&serde_json::json!({
                            "error": "invalid_wallet_nonce",
                            "error_description": "exactly one wallet_nonce is required",
                        }))?;
                        response.status = 400;
                        return Ok(BackendAction::Respond(response));
                    }
                    // Rotation: re-sign by the generation the flow was
                    // created under — the re-issued request must carry the
                    // same chain its client_id hashes from, so a flow
                    // created before a key rotation is completed with the
                    // previous pair, not the current one.
                    let (signer, chain) = self.signer_generation_for(&jar)?;
                    jar = oid4vp::reissue_request_with_wallet_nonce(
                        &jar,
                        &nonce.unwrap_or_default(),
                        signer,
                        chain,
                    )
                    .map_err(|e| Error::BadRequest(e.to_string()))?;
                }
                // V-15 (issue #163): the request_uri is retrievable
                // ONCE. The first serve consumes it atomically; a retry
                // within the grace window receives the identical bytes
                // (a transport retry must not restart the flow — the
                // POST path's idempotency is the same wallet_nonce); a
                // later fetch, or a POST with a different nonce, is
                // Gone: the QR harvester's repeated pulls close here.
                let consumed = crate::flow::ConsumedRequest {
                    at: now,
                    wallet_nonce: if ctx.request.method == "POST" {
                        ctx.request.form.get("wallet_nonce").cloned()
                    } else {
                        None
                    },
                    jar: jar.clone(),
                };
                let grace = self.cfg.request_refetch_grace_secs;
                match self.store.consume_request(&id, now, grace, consumed).await {
                    Ok(ConsumeRequestResult::First(_)) => {}
                    Ok(ConsumeRequestResult::Replay(record)) => {
                        // The idempotent retry: the recorded bytes, not a
                        // re-signature (a randomized ES256 would differ
                        // per attempt; the wallet must see the identical
                        // object it already fetched).
                        jar = record.jar;
                    }
                    Ok(ConsumeRequestResult::Gone) => {
                        return Ok(BackendAction::Respond(Response::text(
                            410,
                            "request already retrieved",
                        )));
                    }
                    Ok(ConsumeRequestResult::Unknown) => {
                        return Err(Error::BadRequest("unknown flow".into()));
                    }
                    Ok(ConsumeRequestResult::Expired) => {
                        return Err(Error::BadRequest("expired flow".into()));
                    }
                    Err(_) => {
                        return Ok(BackendAction::Respond(Response::text(
                            503,
                            "flow store unavailable",
                        )));
                    }
                }
                Ok(BackendAction::Respond(
                    Response::new(200)
                        .with_header("content-type", "application/oauth-authz-req+jwt")
                        .with_header("cache-control", "no-store")
                        .with_body(jar.into_bytes()),
                ))
            }
            "response" => Ok(BackendAction::Respond(self.on_wallet_response(ctx).await?)),
            "status" => self.status(ctx).await,
            "complete" => self.complete(ctx).await,
            // The verifier-as-AS metadata (issue #116): RFC 8414 §3.1
            // well-knowns. OpenID4VP makes the verifier its own
            // authorization server; a wallet that requires AS metadata
            // rejects the request at submit when these 404.
            "as_metadata" => {
                if ctx.request.method != "GET" {
                    return Ok(BackendAction::Respond(Response::text(
                        405,
                        "method not allowed",
                    )));
                }
                let origin = Self::origin_of(&self.module_base);
                let document = serde_json::json!({
                    "issuer": origin,
                    "jwks_uri": format!("{origin}/.well-known/jwks.json"),
                    // The request object's signature algorithm(s): the
                    // verifier signs the armed request with ES256.
                    "request_object_signing_alg_values_supported":
                        [self.signing_alg.clone()],
                    "response_types_supported": ["vp_token"],
                    "response_modes_supported": ["direct_post", "direct_post.jwt"],
                    // The verifier is a public client as the AS: no
                    // client authentication takes place at all — the
                    // wallet posts the unsolicited response directly.
                    "token_endpoint_auth_methods_supported": ["none"],
                });
                Ok(BackendAction::Respond(Response::json(&document)?))
            }
            // The verifier's request-signing JWKS: every retained
            // generation's leaf JWK with its x5c chain (the current
            // signer plus the previous ones still serving in-flight
            // flows).
            "jwks" => {
                if ctx.request.method != "GET" {
                    return Ok(BackendAction::Respond(Response::text(
                        405,
                        "method not allowed",
                    )));
                }
                let chains: Vec<&Vec<Vec<u8>>> = self
                    .previous_signers
                    .iter()
                    .map(|(_, chain)| chain)
                    .chain(std::iter::once(&self.chain_der))
                    .collect();
                let mut keys = Vec::new();
                for chain in chains {
                    let Some(leaf) = chain.first() else {
                        continue;
                    };
                    let jwk = siros_verifier_core::sdjwt::jwk_from_cert_der(leaf)
                        .map_err(|e| Error::BadRequest(e.to_string()))?;
                    let mut value = serde_json::to_value(&jwk)
                        .map_err(|e| Error::Config(format!("cannot serialize JWK: {e}")))?;
                    let x5c: Vec<String> = chain
                        .iter()
                        .map(|der| {
                            use base64::Engine as _;
                            base64::engine::general_purpose::STANDARD.encode(der)
                        })
                        .collect();
                    let Some(object) = value.as_object_mut() else {
                        continue;
                    };
                    object.insert("x5c".into(), serde_json::json!(x5c));
                    object.insert("use".into(), serde_json::json!("sig"));
                    keys.push(value);
                }
                let jwks = serde_json::json!({ "keys": keys });
                Ok(BackendAction::Respond(Response::json(&jwks)?))
            }
            other => Err(Error::NoBoundEndpoint(other.into())),
        }
    }
}

// ---- registry ------------------------------------------------------------------------------
// ---- registry ------------------------------------------------------------------------------

/// Registers the `openid4vp` backend type. Construction from config needs key material and a PDP client, which the
/// registry's plain-function constructor cannot carry, so this registers a constructor that fails with a clear
/// error. Applications build [`VpBackend::new`] directly until tunnelbana's `Registry` accepts closures for backends.
pub fn register(registry: &mut Registry) {
    registry.register_backend("openid4vp", |_bx: &BuildContext| {
        Err(Error::Config("openid4vp backend must be constructed with VpBackend::new (needs keys and a PDP client)".into()))
    });
}

#[cfg(test)]
mod request_profile_name_tests {
    use super::*;
    use serde_json::json;

    fn path(segments: &[&str]) -> Vec<Value> {
        segments.iter().map(|s| json!(s)).collect()
    }

    #[test]
    fn the_attribute_name_fallback_skips_trailing_language_tags() {
        // The registry's catalog DCQL: no claim ids, paths descending into
        // JSON-LD language maps. The result page's attribute names must be
        // the claim types, never the language tags — the live GDC drill
        // rendered `nl: ArtEZ` where the request targeted `legalName`.
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "givenName", "und"])).as_deref(),
            Some("givenName")
        );
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "hasClaim", "title", "nl"]))
                .as_deref(),
            Some("title")
        );
        assert_eq!(
            last_non_language_segment(&path(&[
                "credentialSubject",
                "hasClaim",
                "awardedBy",
                "awardingBody",
                "legalName",
                "nl"
            ]))
            .as_deref(),
            Some("legalName")
        );
        // Regional and script variants split at the first hyphen.
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "givenName", "en-US"]))
                .as_deref(),
            Some("givenName")
        );
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "title", "nl-BE"])).as_deref(),
            Some("title")
        );
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "prefLabel", "en-Latn"]))
                .as_deref(),
            Some("prefLabel")
        );
        // Consecutive tags all skip.
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "givenName", "und", "nl"]))
                .as_deref(),
            Some("givenName")
        );
        // Non-EU codes — the full ISO 639-1 registry, not a curated list.
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "familyName", "nb"])).as_deref(),
            Some("familyName")
        );
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "name", "zh-Hant"])).as_deref(),
            Some("name")
        );
    }

    #[test]
    fn the_attribute_name_fallback_keeps_scalar_claims_that_collide_with_language_codes() {
        // A two-segment scalar path is root → claimName: the final segment
        // IS the claim name, even when it collides with a language code —
        // "id" is Indonesian in ISO 639-1, "en" is English. A language map
        // always descends under a claim name (root → claimName → tag), so
        // the skip never reaches below index 1.
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "id"])).as_deref(),
            Some("id")
        );
        assert_eq!(
            last_non_language_segment(&path(&["credentialSubject", "en"])).as_deref(),
            Some("en")
        );
        assert_eq!(
            last_non_language_segment(&path(&["org.iso.18013.5.1", "sex"])).as_deref(),
            Some("sex")
        );
        // Singleton and empty paths never collapse past the first segment.
        assert_eq!(
            last_non_language_segment(&path(&["en"])).as_deref(),
            Some("en")
        );
        assert_eq!(last_non_language_segment(&path(&[])), None);
        // A non-string member (the array-index selector's null, or a
        // bare number) is not a name: the walk continues to the named
        // segment beneath it — ["nationalities", null] names the claim
        // "nationalities", the pre-existing find_map behavior. A path of
        // ONLY non-strings (rejected by validation before this runs, but
        // the helper stays panic-free regardless) yields no name.
        assert_eq!(
            last_non_language_segment(&[json!("nationalities"), json!(null)]).as_deref(),
            Some("nationalities")
        );
        assert_eq!(
            last_non_language_segment(&[json!("credentialSubject"), json!(0)]).as_deref(),
            Some("credentialSubject")
        );
        assert_eq!(last_non_language_segment(&[json!(0)]), None);
        // The valid null-selector path, end to end through the public
        // flow: a DC-API query with ["nationalities", null] derives the
        // "nationalities" attribute — no panic (the round-1 helper
        // returned None and the caller's expect aborted).
        let raw = r#"{"credentials":[{"id":"pid","format":"dc+sd-jwt",
            "meta":{"vct_values":["urn:eudi:pid:1"]},
            "claims":[{"path":["nationalities",null]}]}]}"#;
        let request = {
            let mut r = InternalData::request(crate::ui::DC_API_REQUESTER);
            r.set_attr(crate::ui::DCQL_ATTRIBUTE, raw.to_owned());
            r
        };
        let (_dcql, attributes, _subject) =
            request_profile(&request, &test_defaults()).expect("the null-selector path is valid");
        assert_eq!(
            attributes["nationalities"], "/nationalities",
            "the pointer resolves the null selector exactly as before"
        );
    }

    fn test_defaults() -> VpBackendConfig {
        serde_json::from_value(serde_json::json!({
            "dcql": {"credentials": []},
            "attribute_map": {"givenname": "/given_name"},
            "subject_pointer": "/family_name",
            "role": "pid-provider"
        }))
        .unwrap()
    }

    #[test]
    fn the_dc_api_attribute_map_carries_claim_types_for_language_map_paths() {
        // The end-to-end derivation: a registry-shaped DC-API query produces
        // an attribute map whose names are the claim types (the result page
        // renders these), with the dedup loop separating same-named leaves.
        let raw = r#"{"credentials":[{"id":"diploma","format":"dc+sd-jwt",
            "meta":{"vct_values":["urn:eudi:diploma:1"]},
            "claims":[
              {"path":["credentialSubject","givenName","und"]},
              {"path":["credentialSubject","hasClaim","title","nl"]},
              {"path":["credentialSubject","hasClaim","awardedBy","awardingBody","legalName","nl"]}
            ]}]}"#;
        let request = {
            let mut r = InternalData::request(crate::ui::DC_API_REQUESTER);
            r.set_attr(crate::ui::DCQL_ATTRIBUTE, raw.to_owned());
            r
        };
        let (dcql, attributes, subject_pointer) =
            request_profile(&request, &test_defaults()).expect("the query is valid");
        assert_eq!(dcql["credentials"][0]["id"], "diploma");
        // BTreeMap iteration is ordered; assert by membership, not order.
        let names: Vec<&String> = attributes.keys().collect();
        assert_eq!(names, vec!["givenName", "legalName", "title"]);
        // The first claim's pointer is the subject candidate, verbatim —
        // the skip applies to NAMES, never to the pointers the values
        // resolve through (the nl leaf is what was requested).
        assert_eq!(subject_pointer, "/credentialSubject/givenName/und");
        assert_eq!(
            attributes["legalName"],
            "/credentialSubject/hasClaim/awardedBy/awardingBody/legalName/nl"
        );
    }
}

#[cfg(test)]
mod page_tests {
    use super::*;

    #[test]
    fn qr_page_has_a_local_qr_and_wallet_fallback() {
        let response = qr_page(
            "https://verifier.example/vp",
            "openid4vp://cb?client_id=x&request_uri=https%3A%2F%2Fverifier.example%2Fvp%2Frequest%2F1234567890abcdef",
        )
        .unwrap();
        let html = String::from_utf8(response.body).unwrap();
        assert!(html.contains("<svg"));
        assert!(html.contains("openid4vp://cb"));
        assert!(html.contains("/vp/complete"));
    }

    #[test]
    fn complete_page_shows_a_neutral_spinner_while_pending() {
        let response = waiting_page("https://verifier.example/vp");
        let html = String::from_utf8(response.body).unwrap();
        assert!(html.contains("class=\"siros-spinner\""));
        assert!(html.contains("Verification in progress"));
        assert!(html.contains("/vp/complete"));
        assert!(html.contains("navbar-brand"));
        assert!(!html.contains("siros-pulse"));
    }

    #[test]
    fn launch_responses_carry_everything_the_js_library_needs() {
        let response = dc_api_response(
            "https://verifier.example/vp",
            "https://verifier.example/vp/response/1234567890abcdef",
            "header.payload.signature",
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["request"], "header.payload.signature");
        assert_eq!(
            body["response_uri"],
            "https://verifier.example/vp/response/1234567890abcdef"
        );
        assert_eq!(body["status_uri"], "https://verifier.example/vp/status");
        assert_eq!(body["complete_uri"], "https://verifier.example/vp/complete");

        let response = qr_response(
            "https://verifier.example/vp",
            "haip-vp://cb?client_id=x&request_uri=https%3A%2F%2Fverifier.example%2Fvp%2Frequest%2F1234567890abcdef",
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(body["authorization_request"]
            .as_str()
            .unwrap()
            .starts_with("haip-vp://cb"));
        assert!(body["qr_code"].as_str().unwrap().contains("<svg"));
        assert_eq!(body["status_uri"], "https://verifier.example/vp/status");
    }

    fn test_defaults() -> VpBackendConfig {
        serde_json::from_value(serde_json::json!({
            "dcql": {"credentials": []},
            "attribute_map": {"givenname": "/given_name"},
            "subject_pointer": "/family_name",
            "role": "pid-provider"
        }))
        .unwrap()
    }

    #[test]
    fn custom_dcql_drives_result_mapping_and_subject() {
        let mut request = InternalData::request("ui");
        request.set_attr(
            ui::DCQL_ATTRIBUTE,
            serde_json::to_string(&serde_json::json!({
                "credentials": [{"id": "pid", "format": "dc+sd-jwt", "claims": [
                    {"id": "display_name", "path": ["given_name"]},
                    {"path": ["address", "street_address"]}
                ]}]
            }))
            .unwrap(),
        );
        let (_, attributes, subject) = request_profile(&request, &test_defaults()).unwrap();
        assert_eq!(attributes["display_name"], "/given_name");
        assert_eq!(attributes["street_address"], "/address/street_address");
        assert_eq!(subject, "/given_name");
    }

    #[test]
    fn custom_dcql_rejects_duplicate_json_and_unsupported_queries() {
        let mut request = InternalData::request("ui");
        request.set_attr(ui::DCQL_ATTRIBUTE, r#"{"credentials":[],"credentials":[]}"#);
        assert!(request_profile(&request, &test_defaults()).is_err());
        request.set_attr(ui::DCQL_ATTRIBUTE, r#"{"credentials":[]}"#);
        assert!(request_profile(&request, &test_defaults()).is_err());
        request.set_attr(
            ui::DCQL_ATTRIBUTE,
            r#"{"credentials":[{"id":"pid","format":"mso_mdoc"}]}"#,
        );
        assert!(request_profile(&request, &test_defaults()).is_err());
    }
}
