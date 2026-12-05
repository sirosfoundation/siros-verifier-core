# Deployability & robustness — the analysis (issue #92)

A deployment-facing review of the verifier service: what an operator
needs to run it, what it guarantees under failure, and the load-testing
plan that proves the ceilings. Written against the v0.3.0 line (the
0.3.0 image digest `f8b55c6d…`, the four security advisories).

## 1. Deployability

### 1.1 The minimal working deployment

The service is one binary (the actix `siros-verifier-service`) plus its
inputs:

| Input | Source | Fails the boot? |
|---|---|---|
| `TUNNELBANA_BIND` | env (default `127.0.0.1:9001`) | never (defaults) |
| `proxy.toml` (the deployment config) | file (`--config`/`--config-dir`) | **yes** — every parse error names its path |
| Request-signing key + chain | file paths in config | **yes** — the JWK-thumbprint consistency check refuses a mismatched pair |
| The trust gate's PDP endpoint | config (`trust.pdp_endpoint`) | **yes** at parse; the endpoint itself is runtime-fail-closed |
| Secret-bearing members (`pdp_bearer_token`, the MongoDB `uri`) | inline / `_env` / `_file` (the secret providers) | **yes** — at most one channel per member, resolved at boot |
| The `[wmp]` block (optional) | config | **yes** when present — identity chain/key load, SAN match, RFC 9420 §5.3.1 binding, invites parse, credentials load |

The fail-fast posture is uniform: a misconfigured deployment refuses
to bind with the offending path named — no half-joined surface. The
boot log is effectively the runbook: each refusal carries its config
member and its reason.

**Operator runbook shape** (what to check first):
1. `/health` — the process answers (actix, no store dependency; a
   `200` means the proxy is bound, nothing more).
2. The boot log's `starting siros-verifier-service` line — bind, base URL.
3. The trust gate's receipts (the `trusted` drill lines) — whether
   the PDP answers at all.
4. The per-presentation timing lines (§1.5) — where the time goes.

### 1.2 Configuration surface

`proxy.toml` is strictly parsed (`deny_unknown_fields` in the
sub-structs): a typo refuses the boot naming the path — never a silent
unknown. The secret model is three channels (inline, `_env`, `_file`)
resolved through the provider traits at boot; the deployment's
credential-bearing members take at most one. The k8s patterns (the
`docs/examples/` shapes: env-var, Secret volume) both materialize into
the file/env channels.

The vc-layout tool (shipped in the image) converts a vc-stack
`config.yaml` into a `proxy.toml` with a migration report — the
bootstrap path for deployments coming from that stack.

### 1.3 Image, artifacts, health, shutdown

- **Image**: Alpine/musl, the pinned git-dependency graph, the packaged
  circuit artifact against its pinned `artifact_sha256`, non-root
  `siros` (10001:10001). The release carries the digest, `SHA256SUMS`,
  signed SBOMs and attestations.
- **Health**: `/health` is the liveness signal only. **A readiness
  probe should check more**: the flow store (the `/ui` index exercises
  the proxy end to end) — a deployment note, not a code gap.
- **Shutdown**: actix's default graceful shutdown drains on SIGTERM.
  In-flight presentations hold a flow-store lease; a killed
  mid-processing presentation is recovered by the lease window (the
  wallet's retry re-claims after the deadline) — the documented
  semantics, and the reason the lease/deadline config matters in
  production: `processing_lease_secs` and
  `processing_deadline_secs` must exceed the longest legitimate
  verification (the native ZK path is the long pole).

### 1.4 State and persistence

Two flow stores:
- **memory** (default): process-lifetime state; a restart loses open
  flows (the wallet sees `unknown_flow`/replay refusals — bounded
  blast radius: flows live minutes). Development and single-instance
  deployments only.
- **mongodb**: the HA shape. Atomic claim/finish/collect with lease
  recovery, replay tombstones, retention cleanup — the contract the
  `flow_store` tests pin (and the MongoDB-gated suite validates
  against a real instance in CI). Multi-replica deployments share
  the store; the collection TTL (`expires_at`/`retain_until`) bounds
  growth.

The WMP member state is process-lifetime **by design** (the
orchestrator reconciles membership across redeploys: the restarted
verifier presents a fresh KeyPackage, the orchestrator re-adds). The
[[wmp.groups]] intents re-evaluate at boot; the joins land when the
Welcomes are re-delivered. A WMP redeploy is: stop → start → the
orchestrator's reconciliation — documented in WMP-SURFACE.

### 1.4a The rotation ceremonies (the runbook)

Two keys rotate; each has a retention window and an ordering that a
mis-sequenced deploy gets wrong silently (in-flight flows refuse).

**The state-encryption key** (`state_encryption_key` +
`previous_state_encryption_keys`):
1. Append the CURRENT key to `previous_state_encryption_keys`, set the
   NEW key as `state_encryption_key` — one config change, deployed to
   every replica together.
2. Deploy. Every replica now seals with the new key and decrypts
   both. In-flight flows (sealed under the old key) complete.
3. Wait the flow TTL (`request_ttl_secs`, default 300s — plus the
   retention grace) on EVERY replica.
4. Remove the old key from `previous_state_encryption_keys` and
   deploy again.

A replica with only the new key refuses a pre-rotation flow's
state — the same multi-replica coordination the request-signing
rotation needs (CONFIGURATION.md's note).

**The request-signing pair** (`previous_request_signing_key_path` +
`previous_request_certificate_chain_path`):
The same shape, both paths together or neither, the window covering
`request_ttl_secs` (CONFIGURATION.md's full section).

**The ordering rule for both**: never swap the old key out in the
same deploy that swaps the new key in — the append happens first,
the removal happens in a later deploy after the TTL has passed.

### 1.5 Observability

The per-presentation timing line is the core tool:
`claim/admission/unseal/crypto/trust/status/status_fetch/finalize/total`
in milliseconds — one line per POST, the drill that answers "where did
the time go" without extra tooling. What's missing for production:
- No `/metrics` endpoint (Prometheus): the counts (presentations,
  refusals by code, permit saturation, lease conflicts) are logged but
  not exported — the natural next observability increment.
- No tracing spans: the timing line is per-presentation; cross-flow
  correlation (the WMP consignment leg) will want a trace id.
- The `vp_token` capture logs (target `vp_token`) are heavy by design
  (the identity-assertion handoff) — a deployment wanting them off
  needs the log-filter env (`RUST_LOG` targeting) documented in the
  compose example.

## 2. Robustness

### 2.1 The bounds inventory (every enforced limit)

| Bound | Where | Behavior |
|---|---|---|
| `MAX_HTTP_BODY_BYTES` = 2 MiB | the actix payload config | request refused |
| `MAX_ISSUER_KEY_HINTS` = 64 | `open_response`'s shape validation (#83) | **whole response refused** (never truncated) |
| `max_concurrent_verifications` | the verification semaphore | queued; the lease bounds the wait |
| crypto permits (`max_concurrent_verifications`) | the native-pool semaphore | queued behind the pool |
| `processing_lease_secs` / `processing_deadline_secs` | the flow store lease | the deadline refusal; the lease frees crashed runners |
| request TTL (`request_ttl_secs`, default 300s) | the flow lifetime | expiry; one-time collection; replay tombstones |
| store bound `FLOW_STORE_WRITE_BOUND_SECS` | the terminal write | finalize reserves; late writes conflict |
| the status-list fetch bound (64 KiB), the PDP bound (1 MiB) | `http` module | refused oversized answers |
| §14.2 response_code (256-bit, one-time) | `/complete`'s store gate (#84) | missing/wrong refuses without consuming |

### 2.2 Fail-closed posture (the failure-injection map)

- **PDP unavailable** → `trust_unavailable` (503) for trust-gated
  paths; the warm-receipt window covers a PDP outage up to its
  `next_update`. The WMP paths deny (join/present fail-closed).
- **Flow store unavailable** → 503 with the store named; the
  collection one-time semantics never double-deliver on recovery.
- **Status-list endpoint unreachable/malformed** → the credential
  refuses (fail-closed — #82 made the mdoc path match the SD-JWT
  path's posture).
- **Untrusted issuer** → 403, no claims leak; the issuer binding (#81)
  derives the true signer.
- **Malformed presentation shapes** → the pre-permit refusals (#83):
  nothing about an unverified response reaches the network.
- **The §14.2 gate** (#84): a wrong/missing code refuses without
  consuming; pre-gate records fail closed.

### 2.3 Concurrency hazards (tested shapes)

- The claim race: exactly one wallet response wins (`tokio::join`
  probes in the store contract); the lease window's re-claim path
  (the crashed runner) is pinned by the recovery tests.
- The finalize conflict: a stale claim cannot overwrite a terminal
  outcome.
- The shared-clock tests (the `ClockBumpingClaimStore` fixtures)
  exercise the lease/deadline boundaries exactly.
- The concurrent-replica probes (two replicas, one store): one
  winner, exact one-time delivery — the shape an HA deployment runs.

### 2.4 Known limits (documented, deliberate)

- The in-process flow store is not HA (§1.4).
- The in-process receipt cache (the trust gate) is per-replica; a
  PDP outage is covered per-replica.
- The WMP delivery endpoint's sender authentication is the configured
  candidate (mTLS/signature is the open item in WMP-SURFACE).
- The §14.2 cross-device relay needs the wallet-side change
  (wallet-frontend#490 / wallet-core#136) — the DC API path is
  unaffected.

## 3. The load-testing plan (the proposal)

### 3.1 What to measure

| Metric | Source | Why |
|---|---|---|
| End-to-end presentation rate (wallet POST → result collect) | the driver | the headline capacity |
| The step-split latency (p50/p95/p99) per timing column | the service's own log line | where the time goes under load |
| Permit saturation (`admission_ms` queues) | the same | the configured ceilings' reality |
| Refusal throughput (the #83 shapes: unrequested ids, hints over budget, malformed) | the driver | the pre-permit path must be cheap |
| The trust gate's receipt behavior under a PDP slowdown | the driver + PDP stub | the receipt window's real coverage |
| The lease/deadline boundary under a stalled verifier | the driver | the recovery window's real behavior |
| The ZK path (native pool) with the long proofs | the driver | the crypto ceiling |

### 3.2 The harness (the proposed shape)

A `scripts/load/` directory, checked in, three pieces:

1. **`wallet.py`** — a synthetic wallet: mint a key, fetch the
   request object, mint a key-bound SD-JWT (or an mdoc or a zkp_req
   fixture), POST the response, collect. Parameterized: honest vs.
   hostile (the #83/#84 shapes), pacing, and the credential count.
2. **`drive.py`** — the orchestration: N concurrent wallets at a
   target rate against a URL; collects the service's timing lines
   (parse the log or scrape a sidecar) into a CSV; prints the
   p50/p95/p99 per column and the refusal rates.
3. **`pdp_stub.py`** — the controllable PDP: an allow/deny/slow
   answer per request, for the receipt-window and fail-closed legs.

The drivers are deliberately plain HTTP + the verifier's own fixtures
(the `testutil` shapes exist in-repo for the Python port); no k6/Gatling
dependency — a `python3 scripts/load/drive.py --url … --rps …`
any deployment can run. (If the org prefers k6, the same scenarios
map one-to-one; the recommendation is plain-Python first for the
zero-dependency shape, k6 later if the dashboards are wanted.)

### 3.3 The scenarios (each a pass/fail + a number)

1. **Honest soak**: 30 min at ascending RPS until the refusal rate
   exceeds 1% — the capacity number, with the step-split at the
   ceiling.
2. **Hostile soak**: the #83/#84 shapes at the same rate — the
   refusal path's cost must not move the p99 (the pre-permit design
   claims it; the test proves it).
3. **PDP outage**: kill the PDP stub mid-run — the receipt window
   covers; the 503s surface after `refresh_after`; recovery restores.
4. **Stall injection**: a verifier replica stalled past its lease —
   the wallet retry's re-claim window measured.
5. **The WMP join burst**: the orchestrator's delivery channel under
   a burst of Welcomes (the join path's own semaphore-free
   serializability).

### 3.4 Deliverables

- The harness (`scripts/load/`) + a docs runbook
  (`docs/LOAD-TESTING.md`) with the scenario matrix.
- The first capacity report: the v0.3.0 image's numbers on a
  single-replica + MongoDB deployment, filed as the issue's evidence
  when the harness lands.
