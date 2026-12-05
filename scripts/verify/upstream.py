#!/usr/bin/env python3
"""Local echo upstream for the verification harness (stdlib only).

Returns the Authorization header it received in the response body,
so the harness can prove the gateway injected a token upstream and
redacted it from the response. It never stores the token: the log
records only the auth scheme, the token prefix (first 8 chars) and
its length.
"""
import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        with open(self.server.log_path, "a") as f:
            f.write(json.dumps({
                "method": "GET",
                "path": self.path,
                "auth_scheme": scheme,
                "auth_prefix": token[:8],
                "auth_len": len(token),
            }) + "\n")
        body = json.dumps({"echo": auth, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--log", dest="log_path", required=True)
    args = ap.parse_args()
    srv = HTTPServer(("127.0.0.1", args.port), Handler)
    srv.log_path = args.log_path
    print(f"upstream listening on 127.0.0.1:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
