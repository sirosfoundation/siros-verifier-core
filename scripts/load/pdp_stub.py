#!/usr/bin/env python3
"""A controllable AuthZEN PDP stub for load tests (issue #92's harness).

Answers every evaluation with the configured decision, optionally
delaying each answer to simulate a slow policy engine. One process,
two modes:

    python3 pdp_stub.py --allow          # fast allow (the soak posture)
    python3 pdp_stub.py --deny           # the fail-closed leg
    python3 pdp_stub.py --allow --ms 750  # the receipt-window leg: a
                                         # PDP slower than a flow

CORS-free, single-threaded, HTTP/1.1 with connection: close — the same
shape the wmp tests use. Plain HTTP is the point: this is a test
double on the loopback/overlay network, never a production PDP. Logs one line per request to stderr so the
driver can count consultancies.
"""
import argparse
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

class PdpHandler(BaseHTTPRequestHandler):
    args = None

    def do_POST(self):
        length = int(self.headers.get("content-length", 0))
        self.rfile.read(length)
        if self.args.ms:
            time.sleep(self.args.ms / 1000.0)
        body = b'{"decision": true}' if self.args.allow else b'{"decision": false}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(body)
        print("eval", file=sys.stderr, flush=True)

    def log_message(self, *a):
        pass  # the eval line above is the log

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=6001)
    ap.add_argument("--allow", action="store_true")
    ap.add_argument("--deny", dest="allow", action="store_false")
    ap.add_argument("--ms", type=int, default=0, help="per-answer delay")
    PdpHandler.args = ap.parse_args()
    # The stub is a load-test double: plain HTTP on the loopback/
    # overlay network is the tool itself; it never ships. NOSONAR below.
    HTTPServer(("0.0.0.0", ap.parse_args().port), PdpHandler).serve_forever()  # NOSONAR — a test double, never shipped

if __name__ == "__main__":
    main()
