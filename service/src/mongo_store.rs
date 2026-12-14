//! MongoDB flow storage with atomic response claims and one-time collection.

use std::future::IntoFuture;
use std::time::Duration;

use async_trait::async_trait;
use grindvakt::provider::TokenUseStore;
use mongodb::bson::{self, doc, DateTime, Document};
use mongodb::error::{ErrorKind, WriteFailure};
use mongodb::options::{
    Acknowledgment, ClientOptions, FindOneAndUpdateOptions, IndexOptions, ReturnDocument,
    WriteConcern,
};
use mongodb::{Client, Collection, IndexModel};
use serde::{Deserialize, Serialize};
use siros_verifier_core_tunnelbana::{
    ClaimResult, CollectResult, ConsumeRequestResult, ConsumedRequest, FinishResult, Flow,
    FlowStore, FlowStoreError, Outcome, StoreResult, TerminalOutcome, FLOW_SCHEMA_VERSION,
    FLOW_STORE_WRITE_BOUND_SECS,
};

/// The adapter reserves this bound at the end of every processing lease;
/// the stores never take longer for one write.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(FLOW_STORE_WRITE_BOUND_SECS as u64);
const RETENTION_INDEX: &str = "retain_at_ttl";
const TOKEN_USE_INDEX: &str = "expires_at_ttl";

#[derive(Debug, Serialize, Deserialize)]
struct MongoFlow {
    #[serde(flatten)]
    flow: Flow,
    /// BSON DateTime required by MongoDB's TTL index. Application filters use
    /// `retain_until` because TTL deletion itself is asynchronous.
    retain_at: DateTime,
}

impl MongoFlow {
    fn new(flow: Flow) -> Self {
        let retain_at = DateTime::from_millis(flow.retain_until.saturating_mul(1000));
        Self { flow, retain_at }
    }

    fn decode(self) -> StoreResult<Flow> {
        if self.flow.schema_version != FLOW_SCHEMA_VERSION {
            return Err(FlowStoreError("unsupported flow schema version".into()));
        }
        if self.retain_at.timestamp_millis() != self.flow.retain_until.saturating_mul(1000) {
            return Err(FlowStoreError(
                "inconsistent flow retention deadline".into(),
            ));
        }
        Ok(self.flow)
    }
}

pub struct MongoFlowStore {
    flows: Collection<MongoFlow>,
}

impl MongoFlowStore {
    pub async fn connect(uri: &str, database: &str, collection: &str) -> StoreResult<Self> {
        let client = mongo_client(uri).await?;
        let flows = client
            .database(database)
            .collection::<MongoFlow>(collection);
        create_ttl_index(&flows, "retain_at", RETENTION_INDEX).await?;
        Ok(Self { flows })
    }

    async fn load(&self, id: &str, now: i64) -> StoreResult<Option<Flow>> {
        bounded(
            "MongoDB flow read failed",
            self.flows
                .find_one(doc! { "_id": id, "retain_until": { "$gt": now } })
                .max_time(OPERATION_TIMEOUT),
        )
        .await?
        .map(MongoFlow::decode)
        .transpose()
    }

    fn update_options(return_document: ReturnDocument) -> FindOneAndUpdateOptions {
        FindOneAndUpdateOptions::builder()
            .return_document(return_document)
            .max_time(OPERATION_TIMEOUT)
            .build()
    }

    /// `response_code` (issue #84, OpenID4VP §14.2) persists with a terminal
    /// outcome: minted by the `direct_post` finish, presented (and matched)
    /// atomically by the collecting transition's filter.
    #[allow(clippy::too_many_arguments)]
    async fn transition(
        &self,
        filter: Document,
        outcome: Outcome,
        lease_until: i64,
        return_document: ReturnDocument,
        failure_description: Option<&str>,
        response_code: Option<&str>,
    ) -> StoreResult<Option<Flow>> {
        let clear_secrets = !matches!(&outcome, Outcome::Processing(_));
        let outcome = bson::to_bson(&outcome)
            .map_err(|e| FlowStoreError(format!("flow outcome encoding failed: {e}")))?;
        let update = if clear_secrets {
            // The Response Code is not a session secret: it must survive the
            // terminal write (the collecting browser still has to present
            // it), so it is set alongside the outcome, never cleared here.
            let mut set = doc! {
                "outcome": outcome,
                "jar": "",
                "sealed_session": "",
            };
            if let Some(description) = failure_description {
                set.insert("failure_description", description);
            }
            if let Some(code) = response_code {
                set.insert("response_code", code);
            }
            doc! { "$set": set }
        } else {
            // Only in-flight claims carry a processing lease deadline; the
            // terminal transitions below never read it.
            doc! { "$set": { "outcome": outcome, "lease_until": lease_until } }
        };
        bounded(
            "MongoDB flow transition failed",
            self.flows
                .find_one_and_update(filter, update)
                .with_options(Self::update_options(return_document)),
        )
        .await?
        .map(MongoFlow::decode)
        .transpose()
    }
}

#[async_trait]
impl FlowStore for MongoFlowStore {
    async fn insert(&self, flow: Flow, _now: i64) -> StoreResult<()> {
        bounded(
            "MongoDB flow insert failed",
            self.flows.insert_one(MongoFlow::new(flow)),
        )
        .await?;
        Ok(())
    }

    async fn get(&self, id: &str, now: i64) -> StoreResult<Option<Flow>> {
        self.load(id, now).await
    }

    async fn claim(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        lease_secs: i64,
    ) -> StoreResult<ClaimResult> {
        let Some(current) = self.load(id, now).await? else {
            return Ok(ClaimResult::Unknown);
        };
        if current.expired(now) {
            return Ok(ClaimResult::Expired);
        }
        match &current.outcome {
            Outcome::Pending => {}
            // An expired lease frees the slot for a retrying wallet while the
            // request is still live, so a runner that died mid-processing
            // cannot strand the flow. Past request expiry no re-drive could
            // succeed, and the original holder may still finish and deliver.
            Outcome::Processing(_) if current.lease_until <= now && now < current.expires_at => {}
            _ => return Ok(ClaimResult::Replay),
        }
        let claimed = self
            .transition(
                doc! {
                    "_id": id,
                    "retain_until": { "$gt": now },
                    "$or": [
                        { "outcome.state": "pending", "expires_at": { "$gt": now } },
                        { "outcome.state": "processing", "expires_at": { "$gt": now }, "lease_until": { "$lte": now } },
                        { "outcome.state": "processing", "expires_at": { "$gt": now }, "lease_until": { "$exists": false } },
                    ],
                },
                Outcome::Processing(claim_id.to_owned()),
                now.saturating_add(lease_secs),
                ReturnDocument::After,
                None,
                None,
            )
            .await?;
        if let Some(flow) = claimed {
            return Ok(ClaimResult::Claimed(Box::new(flow)));
        }
        // A competing replica won or the request crossed its expiry boundary.
        Ok(match self.load(id, now).await? {
            None => ClaimResult::Unknown,
            Some(flow) if flow.expired(now) => ClaimResult::Expired,
            Some(_) => ClaimResult::Replay,
        })
    }

    async fn finish(
        &self,
        id: &str,
        now: i64,
        claim_id: &str,
        outcome: TerminalOutcome,
        response_code: Option<&str>,
    ) -> StoreResult<FinishResult> {
        let failure_description = match &outcome {
            TerminalOutcome::Failed { description, .. } => Some(description.clone()),
            _ => None,
        };
        // The §14.2 Response Code (issue #84) persists with a done outcome
        // (None on a failure: no credential material, no gate).
        let response_code = match &outcome {
            TerminalOutcome::Done(_) => Some(response_code.unwrap_or("")),
            TerminalOutcome::Failed { .. } => None,
        };
        let finished = self
            .transition(
                doc! {
                    "_id": id,
                    "retain_until": { "$gt": now },
                    "outcome.state": "processing",
                    "outcome.value": claim_id,
                },
                outcome.into(),
                0,
                ReturnDocument::Before,
                failure_description.as_deref(),
                response_code,
            )
            .await?
            .is_some();
        Ok(if finished {
            FinishResult::Finished
        } else {
            FinishResult::Conflict
        })
    }

    async fn consume_request(
        &self,
        id: &str,
        now: i64,
        grace_secs: i64,
        consumed: ConsumedRequest,
    ) -> StoreResult<ConsumeRequestResult> {
        // The atomic first-serve claim: the $set rides a filter that
        // matches only an open, unconsumed flow — a concurrent second
        // fetch loses the race and falls to the loaded-record check.
        let consumed_bson = bson::to_bson(&consumed)
            .map_err(|e| FlowStoreError(format!("request consumption encoding failed: {e}")))?;
        let first = bounded(
            "MongoDB request consumption failed",
            self.flows
                .find_one_and_update(
                    doc! {
                        "_id": id,
                        "retain_until": { "$gt": now },
                        "outcome.state": "pending",
                        "expires_at": { "$gt": now },
                        "request_consumed": bson::Bson::Null,
                    },
                    doc! { "$set": { "request_consumed": consumed_bson } },
                )
                .with_options(Self::update_options(ReturnDocument::Before)),
        )
        .await?;
        if let Some(mflow) = first {
            return Ok(ConsumeRequestResult::First(Box::new(mflow.decode()?)));
        }
        // The lost race / the retry: load and judge the recorded serve.
        let Some(flow) = self.load(id, now).await? else {
            return Ok(ConsumeRequestResult::Unknown);
        };
        if flow.expired(now) {
            return Ok(ConsumeRequestResult::Expired);
        }
        match flow.request_consumed {
            Some(record) => {
                let within_grace = now - record.at <= grace_secs;
                let same_nonce = match (&record.wallet_nonce, &consumed.wallet_nonce) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                };
                if within_grace && same_nonce {
                    Ok(ConsumeRequestResult::Replay(record))
                } else {
                    Ok(ConsumeRequestResult::Gone)
                }
            }
            None => Err(FlowStoreError(
                "invalid MongoDB request-consumption state: no match and no record".into(),
            )),
        }
    }

    async fn collect(
        &self,
        id: &str,
        now: i64,
        response_code: Option<&str>,
    ) -> StoreResult<CollectResult> {
        // The §14.2 gate (issue #84): a done flow is collected only by the
        // requester presenting the flow's stored Response Code — the match
        // rides the atomic transition's filter, so a missing or wrong code
        // refuses without consuming (the wallet's `redirect_uri` still
        // completes it). An absent or empty presented code matches nothing:
        // fail closed.
        if let Some(presented) = response_code.filter(|code| !code.is_empty()) {
            let collected = self
                .transition(
                    doc! {
                        "_id": id,
                        "retain_until": { "$gt": now },
                        "outcome.state": "done",
                        "response_code": presented,
                    },
                    Outcome::Collected,
                    0,
                    ReturnDocument::Before,
                    None,
                    None,
                )
                .await?;
            if let Some(flow) = collected {
                return match flow.outcome {
                    Outcome::Done(result) => Ok(CollectResult::Done(result)),
                    _ => Err(FlowStoreError("invalid MongoDB collect transition".into())),
                };
            }
        }
        // Refusals and request expiry need no gate: their pages carry no
        // credential material.
        let collected = self
            .transition(
                doc! {
                    "_id": id,
                    "retain_until": { "$gt": now },
                    "$or": [
                        { "outcome.state": "failed" },
                        { "outcome.state": "pending", "expires_at": { "$lte": now } },
                    ],
                },
                Outcome::Collected,
                0,
                ReturnDocument::Before,
                None,
                None,
            )
            .await?;
        if let Some(flow) = collected {
            let expired = flow.expired(now);
            let failure_description = flow.failure_description.clone();
            let browser_launched =
                siros_verifier_core_tunnelbana::ui::is_ui_requester(flow.requester.as_deref());
            return match flow.outcome {
                Outcome::Failed(code) => Ok(CollectResult::Failed {
                    code,
                    description: failure_description,
                    browser_launched,
                }),
                Outcome::Pending if expired => Ok(CollectResult::Expired),
                _ => Err(FlowStoreError("invalid MongoDB collect transition".into())),
            };
        }
        // No atomic transition matched. A live flow is still in progress —
        // or a done flow whose code did not match, left untouched and
        // collectable by the wallet's return.
        Ok(match self.load(id, now).await? {
            None => CollectResult::Unknown,
            Some(flow) if matches!(flow.outcome, Outcome::Collected) => CollectResult::Unknown,
            Some(flow) if matches!(flow.outcome, Outcome::Done(_)) => CollectResult::CodeMismatch,
            Some(_) => CollectResult::Pending,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct TokenUseMarker {
    #[serde(rename = "_id")]
    token_hash: String,
    expires_at: DateTime,
}

/// Shared one-time use markers for authorization codes, refresh tokens, and
/// private-key client assertions. Only Grindvakt's hashes are stored.
pub struct MongoTokenUseStore {
    markers: Collection<TokenUseMarker>,
}

impl MongoTokenUseStore {
    pub async fn connect(uri: &str, database: &str, collection: &str) -> StoreResult<Self> {
        let client = mongo_client(uri).await?;
        let markers = client
            .database(database)
            .collection::<TokenUseMarker>(collection);
        create_ttl_index(&markers, "expires_at", TOKEN_USE_INDEX).await?;
        Ok(Self { markers })
    }
}

#[async_trait]
impl TokenUseStore for MongoTokenUseStore {
    async fn consume(&self, token_hash: &str, ttl_secs: u64) -> Result<bool, String> {
        let now = DateTime::now();
        let ttl_millis = ttl_secs.max(1).min(i64::MAX as u64) as i64;
        let expires_at = DateTime::from_millis(
            now.timestamp_millis()
                .saturating_add(ttl_millis.saturating_mul(1000)),
        );
        let options = FindOneAndUpdateOptions::builder()
            .upsert(true)
            .return_document(ReturnDocument::Before)
            .max_time(OPERATION_TIMEOUT)
            .build();
        let operation = self
            .markers
            .find_one_and_update(
                doc! { "_id": token_hash, "expires_at": { "$lte": now } },
                doc! { "$set": { "expires_at": expires_at } },
            )
            .with_options(options);
        match tokio::time::timeout(OPERATION_TIMEOUT, operation.into_future()).await {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(error)) if is_duplicate_key(&error) => Ok(false),
            Ok(Err(error)) => Err(store_error("MongoDB token-use consume failed", error).0),
            Err(_) => Err("MongoDB token-use consume failed: operation timed out".into()),
        }
    }
}

fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    match error.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(error)) => error.code == 11000,
        ErrorKind::Command(error) => error.code == 11000,
        _ => false,
    }
}

async fn mongo_client(uri: &str) -> StoreResult<Client> {
    let mut options = bounded("invalid MongoDB configuration", ClientOptions::parse(uri)).await?;
    options.app_name = Some("siros-verifier-service".into());
    options.connect_timeout = Some(OPERATION_TIMEOUT);
    options.server_selection_timeout = Some(OPERATION_TIMEOUT);
    options.write_concern = Some(
        WriteConcern::builder()
            .w(Acknowledgment::Majority)
            .w_timeout(OPERATION_TIMEOUT)
            .build(),
    );
    let client = Client::with_options(options)
        .map_err(|e| store_error("MongoDB client initialization failed", e))?;
    bounded(
        "MongoDB ping failed",
        client
            .database("admin")
            .run_command(doc! { "ping": 1, "maxTimeMS": 5000 }),
    )
    .await?;
    Ok(client)
}

async fn create_ttl_index<T: Send + Sync>(
    collection: &Collection<T>,
    field: &str,
    name: &str,
) -> StoreResult<()> {
    bounded(
        "MongoDB retention index creation failed",
        collection
            .create_index(
                IndexModel::builder()
                    .keys(doc! { field: 1 })
                    .options(
                        IndexOptions::builder()
                            .name(Some(name.to_owned()))
                            .expire_after(Duration::ZERO)
                            .build(),
                    )
                    .build(),
            )
            .max_time(OPERATION_TIMEOUT),
    )
    .await?;
    Ok(())
}

/// Every MongoDB operation runs inside the write bound: the timeout fails
/// closed, and no operation outlives the window a processing lease reserves.
async fn bounded<T>(
    context: &str,
    operation: impl IntoFuture<Output = std::result::Result<T, mongodb::error::Error>>,
) -> StoreResult<T> {
    match tokio::time::timeout(OPERATION_TIMEOUT, operation.into_future()).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(store_error(context, error)),
        Err(_) => Err(FlowStoreError(format!("{context}: operation timed out"))),
    }
}

fn store_error(context: &str, error: mongodb::error::Error) -> FlowStoreError {
    FlowStoreError(format!("{context}: {error}"))
}
