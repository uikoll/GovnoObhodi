#!/usr/bin/env python3
# Python 3, file: mock_server.py, target: local OldGuard backend emulator (launcher-side)
# Emulates the OldRust launcher's backend surface (auth + loader + manifest) with NO real
# checks: every request is logged, tokens are dummy, payloads come from ./payloads/.
#
# Observed endpoints / headers (from OldRust.exe strings):
#   OAuth:  /api/auth/launcher/authorize, /token, /me, /revoke   (PKCE, oldrust://auth/callback)
#   Loader: /api/loader/session-<id>, /api/loader/native, /api/loader/core
#           headers: Authorization: Bearer, X-Launcher-Request-ID,
#                    X-OG-Timestamp, X-OG-Nonce, X-OG-Signature, X-OldGuard-SHA256
#   CDN:    /manifest/manifest.json, /launcher/manifest.json, /updates/latest.json,
#           /updates/<a>_to_<b>/manifest.json
#   Misc:   /api/v1/news, /v1/servers/online, /v1/wipes/calendar, /health
#
# Live probe of the real anticheat.olddeveloper.app (2026-12-24, no auth):
#   GET /api/loader/native -> 200 Content-Disposition "OldGuard.Bridge.dll", 65536
#        random bytes, X-Oldguard-Sha256 matches the body, body differs every
#        request -> decoy for unauthenticated callers, not the real module.
#   GET /api/loader/core   -> 200 filename "OldGuard.dll", same 64 KiB decoy.
#   Bogus "Authorization: OldGuardBearer ..." -> 401 Unauthorized.
#   POST /api/loader/session-<suffix> without body -> 400 "Session request must
#        not have a body" (exact suffix unknown; launcher builds it dynamically).
#   GET /health -> {"status":"ok", ...} (NestJS terminus).
# Session -> token flow requires an OAuth-authorized launcher account, so the real
# native/core payloads are not downloadable anonymously.
import argparse, hashlib, json, os, sys, time, base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
PAYLOADS = os.path.join(ROOT, "payloads")

def now_ms():
    return int(time.time() * 1000)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[mock] %s %s\n" % (self.command, self.path))

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _log_req(self, body):
        print("\n=== %s %s" % (self.command, self.path))
        for k, v in self.headers.items():
            if k.lower() in ("host", "content-length", "connection"):
                continue
            print("   %s: %s" % (k, v))
        if body:
            try:
                print("   body:", body.decode("utf-8", "replace")[:800])
            except Exception:
                print("   body(bin):", len(body), "bytes")

    def _serve_payload(self, name):
        # native/core DLLs staged in ./payloads/<name>.bin (launcher checks X-OldGuard-SHA256)
        path = os.path.join(PAYLOADS, name + ".bin")
        if not os.path.exists(path):
            self._json({"error": "payload_missing", "name": name}, 404)
            return
        data = open(path, "rb").read()
        sha = hashlib.sha256(data).hexdigest()
        self._send(200, data, "application/octet-stream", {"X-OldGuard-SHA256": sha})

    def do_POST(self):
        body = self._read_body()
        self._log_req(body)
        p = urlparse(self.path).path
        if p.startswith("/api/loader/session"):
            # observed response fields: token, expiresIn, code, serverTimeUnixSeconds
            self._json({
                "token": "emu-" + base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("="),
                "expiresIn": 3600,
                "code": "ok",
                "serverTimeUnixSeconds": int(time.time()),
            })
            return
        if p.startswith("/api/auth/launcher/token"):
            self._json({"access_token": "emu-access", "refresh_token": "emu-refresh",
                        "token_type": "Bearer", "expires_in": 3600})
            return
        self._json({"ok": True})

    def do_GET(self):
        self._log_req(b"")
        p = urlparse(self.path).path
        if p == "/api/loader/native":
            self._serve_payload("native")
        elif p == "/api/loader/core":
            self._serve_payload("core")
        elif p == "/api/auth/launcher/me":
            self._json({"id": "emu-user", "name": "emulator", "banned": False})
        elif p in ("/manifest/manifest.json", "/launcher/manifest.json", "/updates/latest.json"):
            self._json({"version": "emu", "files": [], "transitions": []})
        elif p == "/api/v1/news":
            self._json({"news": []})
        elif p == "/v1/servers/online":
            self._json({"servers": []})
        elif p == "/v1/wipes/calendar":
            self._json({"wipes": []})
        elif p == "/health":
            self._json({"status": "ok", "info": {"emulator": {"status": "up"}}})
        else:
            self._json({"error": "not_found", "path": p}, 404)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    a = ap.parse_args()
    os.makedirs(PAYLOADS, exist_ok=True)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print("[mock] OldGuard backend emulator on http://%s:%d" % (a.host, a.port))
    print("[mock] payloads: native.bin / core.bin in %s" % PAYLOADS)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
