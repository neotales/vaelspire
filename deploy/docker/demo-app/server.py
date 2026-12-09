#!/usr/bin/env python3
"""Tiny protected backend app that echoes Vaelspire forward-auth / outpost identity headers."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import json
import os

APP_NAME = os.environ.get("APP_NAME", "demo-app")
PORT = int(os.environ.get("PORT", "8000"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        print(f"[{APP_NAME}] {self.address_string()} - {format % args}", flush=True)

    def _handle(self, method: str) -> None:
        identity = {}
        for k, v in self.headers.items():
            kl = k.lower()
            if kl.startswith("x-vaelspire-") or kl.startswith("x-auth-"):
                identity[kl] = v

        payload = {
            "app": APP_NAME,
            "method": method,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "identity": identity,
        }

        accept = self.headers.get("Accept", "")
        if "text/html" in accept and "application/json" not in accept:
            body = (
                "<!doctype html><html><body style='background:#0c0a09;color:#f5f5f4;"
                "font-family:system-ui;padding:24px'>"
                f"<h1>Protected App: {html.escape(APP_NAME)}</h1>"
                f"<p>Path: <code>{html.escape(self.path)}</code></p>"
                f"<pre>{html.escape(json.dumps(payload, indent=2))}</pre>"
                "</body></html>"
            ).encode()
            ctype = "text/html; charset=utf-8"
        else:
            body = (json.dumps(payload) + "\n").encode()
            ctype = "application/json; charset=utf-8"

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._handle("GET")

    def do_HEAD(self):
        self._handle("HEAD")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            self.rfile.read(length)
        self._handle("POST")


if __name__ == "__main__":
    print(f"[{APP_NAME}] listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
