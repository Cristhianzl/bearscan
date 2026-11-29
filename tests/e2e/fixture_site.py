"""A deliberately insecure local site that bearscan's --url checks must catch.

Usage: python3 tests/e2e/fixture_site.py [port] [https_port] [cert.pem key.pem]
"""

from __future__ import annotations

import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Why: the fake credential is assembled at runtime so this file never holds a credential-shaped string.
FAKE_KEY = "AKIA" + "Q4M7XW2RT9LZ8KPN"
PAGES = {
    "/": (
        "text/html",
        "<!doctype html><html><head><title>Fixture shop</title></head><body>"
        '<a href="/about">About</a> <a href="/account">Account</a>'
        '<div id="app"></div><script>'
        "fetch('/api/profile').then(r => r.json()).then(p => {"
        "document.getElementById('app').textContent = p.name;"
        "fetch('/api/users').then(r => r.json());});"
        "</script></body></html>",
    ),
    "/about": ("text/html", "<html><body><h1>About</h1><a href='/'>Home</a></body></html>"),
    "/account": ("text/html", "<html><body><h1>Account</h1><a href='/about'>About</a></body></html>"),
    "/api/profile": ("application/json", json.dumps({"id": 7, "name": "Ana", "email": "ana@example.com"})),
    "/api/users": (
        "application/json",
        json.dumps(
            [
                {"id": 1, "email": "ana@example.com", "password_hash": "$2b$12$" + "x" * 53, "role": "admin"},
                {"id": 2, "email": "bob@example.com", "api_key": FAKE_KEY, "role": "user"},
            ]
        ),
    ),
    "/.env": ("text/plain", "APP_ENV=staging\nDB_PASSWORD=fixture-password-123\n"),
    "/.git/config": ("text/plain", '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = x\n'),
}


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        content_type, body = PAGES.get(self.path.split("?", 1)[0], ("text/html", "<h1>Not found</h1>"))
        status = 200 if self.path.split("?", 1)[0] in PAGES else 404
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Set-Cookie", "session=fixture-session-id; Path=/")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("X-Powered-By", "Express")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:
        return


def serve(port: int, https_port: int | None, cert: str | None, key: str | None) -> None:
    servers = [ThreadingHTTPServer(("0.0.0.0", port), FixtureHandler)]  # noqa: S104
    if https_port and cert and key:
        secure = ThreadingHTTPServer(("0.0.0.0", https_port), FixtureHandler)  # noqa: S104
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        secure.socket = context.wrap_socket(secure.socket, server_side=True)
        servers.append(secure)
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == "__main__":
    args = sys.argv[1:]
    serve(
        int(args[0]) if args else 8088,
        int(args[1]) if len(args) > 1 else None,
        args[2] if len(args) > 2 else None,
        args[3] if len(args) > 3 else None,
    )
