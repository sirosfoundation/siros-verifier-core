# Load testing the verifier (issue #92's harness)

The harness is deliberately dependency-free: Python 3's stdlib only,
runnable against any deployment. Three pieces:

- `scripts/load/pdp_stub.py` — a controllable AuthZEN PDP (allow/deny,
  a per-answer delay for the receipt-window leg).
- `scripts/load/drive.py` — the load driver. Default traffic is the
  **hostile shapes** (the #83 pre-permit refusals: a query the verifier
  never configured); `--honest` drives the full presentation leg when
  the deployment has a matching preset.
- `scripts/load/README` scenarios below.

## Runbook

### 1. The stack under test

A single-replica verifier + the MongoDB store + the PDP stub:

```sh
docker run -d --name mongo -p 27017:27017 mongo:7.0
python3 scripts/load/pdp_stub.py --port 6001 --allow &
# the verifier: proxy.toml with trust.pdp_endpoint = http://localhost:6001/evaluation
#   and [storage] backend = "mongodb", uri = ... ; then:
SIROS_VERIFIER_IMAGE=ghcr.io/sirosfoundation/siros-verifier-core@sha256:<digest> \
  docker compose up -d
```

### 2. The scenarios

| # | Scenario | Command | Pass shape |
|---|---|---|---|
| 1 | Honest soak | `drive.py --url … --honest --rps 5` ascending until >1% refusals | the capacity number + the step-split at the ceiling |
| 2 | Hostile soak | `drive.py --url … --rps 25 --for-secs 300` | the pre-permit refusals' p99 does not move vs. idle |
| 3 | PDP outage | start the drive, `kill` the stub mid-run, restart it | the receipt window covers; 503s surface after `refresh_after`; recovery restores |
| 4 | Stall injection | SIGSTOP the verifier mid-presentation past `processing_lease_secs` | the wallet retry re-claims within the lease window |
| 5 | WMP join burst | N parallel `POST /wmp/joins` | serialized, no double-join |

### 3. What to record

The service's own per-presentation timing line is the primary metric:
copy the `claim/admission/unseal/crypto/trust/status/finalize` columns
at each scenario's ceiling into the capacity report (issue #92's
evidence). The driver's refusal mix (status counts + p50/p95/p99) is
the second column.

## Known limits of the harness

- The hostile leg exercises the pre-permit refusals and the §14.2
  gate, not the full crypto pipeline (the honest leg needs a matching
  preset + a real issuer fixture — the conformance suite's replay is
  the realistic full-flow driver; a `--conformance-replay` mode is the
  harness's next increment).
- The driver is process-per-scenario; no distributed generation. A
  single host saturates at the verifier's CPU, which is the point: the
  crypto ceiling, not the network's.
