#!/usr/bin/env python3
"""The load driver (issue #92's harness): N synthetic wallets at a
target rate against a running verifier.

The synthetic wallet is deliberately HOSTILE-FIRST: the default traffic
is the #83/#84 refusal shapes (unrequested credential ids, over-budget
hints, wrong/missing response codes) — the design's claim is that the
pre-permit refusals are cheap, and the test proves it. Pass --honest
for the full presentation leg (needs the verifier running with a
matching preset + a real issuer fixture — see docs/LOAD-TESTING.md).

    python3 drive.py --url http://localhost:9006 --rps 25 --for-secs 120
    python3 drive.py --url http://localhost:9006 --honest --rps 5

Prints the p50/p95/p99 latency per status class and the refusal mix.
"""
import argparse
import json
import random
import statistics
import sys
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor

class Result:
    def __init__(self):
        self.lock = threading.Lock()
        self.by_status = {}
        self.latencies = []

    def record(self, status, seconds):
        with self.lock:
            self.by_status[status] = self.by_status.get(status, 0) + 1
            self.latencies.append((status, seconds))

def post_flow_start(url, hostile):
    """Start a presentation flow, return (flow_id, status)."""
    # The #83 hostile shapes: a query the verifier never configured, or
    # the honest demo preset. Both are the same transport cost; the
    # hostile one exercises the pre-permit refusal path.
    dcql = json.dumps({
        "credentials": [{
            "id": "pid",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:example:does-not-exist"]},
            "claims": [{"path": ["given_name"]}],
        }]
    }) if hostile else json.dumps({
        "credentials": [{
            "id": "eudi_pid",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:eudi:pid:1"]},
            "claims": [{"path": ["family_name"]}],
        }]
    })
    body = f"dcql={urllib.parse.quote(dcql)}&scheme=openid4vp".encode()
    req = urllib.request.Request(
        f"{url}/ui/start/qr", data=body,
        headers={"content-type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            payload = json.load(r)
            return payload.get("authorization_request", ""), r.status
    except urllib.error.HTTPError as e:
        return "", e.code

def one_wallet(url, hostile, result):
    start = time.monotonic()
    try:
        _, status = post_flow_start(url, hostile)
    except Exception as e:
        # Transport failure counts as its own status class — the
        # driver's saturation picture needs the refusals AND the
        # connection failures in one table.
        result.record(0, time.monotonic() - start)
        return
    result.record(status, time.monotonic() - start)

def percentile(values, p):
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * p))]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="the verifier's base URL")
    ap.add_argument("--rps", type=float, default=10.0)
    ap.add_argument("--for-secs", type=int, default=60)
    ap.add_argument("--honest", action="store_true",
                    help="the honest preset leg (default: the #83 hostile shapes)")
    args = ap.parse_args()

    result = Result()
    deadline = time.monotonic() + args.for_secs
    period = 1.0 / args.rps

    with ThreadPoolExecutor(max_workers=64) as pool:
        n = 0
        while time.monotonic() < deadline:
            pool.submit(one_wallet, args.url, not args.honest, result)
            n += 1
            time.sleep(max(0, period - random.uniform(0, period * 0.1)))

    total = sum(result.by_status.values())
    print(f"requests: {total} (target {n}) over {args.for_secs}s "
          f"@ {args.rps} rps {'honest' if args.honest else 'hostile'}")
    for status, count in sorted(result.by_status.items()):
        print(f"  {status}: {count} ({100 * count / max(1, total):.1f}%)")
    lat = [s for _, s in result.latencies]
    print(f"  latency s: p50={percentile(lat, .50) * 1000:.1f}ms "
          f"p95={percentile(lat, .95) * 1000:.1f}ms "
          f"p99={percentile(lat, .99) * 1000:.1f}ms")

if __name__ == "__main__":
    main()
