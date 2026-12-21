"""Disposable loopback HTTPS Arcum Auth lab listener for HZ-334.

AI work, NOT RELEASE, not independently reviewed by a human specialist.
Speaks the exact HTTPS + pinned-CA + DPoP + JSON wire contract consumed by
horizon-auth against a live local listener, with a mode file to test both
positive and fail-closed negative scenarios (fallback, revoked, wrong-audience,
wrong-scope). Not a production Auth service and grants no release authority.
"""

import http.server
import json
import pathlib
import signal
import ssl
import subprocess
import sys
import time


def gen_tls(cert_dir: pathlib.Path):
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.pem"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_crt = cert_dir / "server.pem"
    ext = cert_dir / "ext.cnf"
    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt),
        "-days", "1", "-subj", "/CN=horizon-hz334-lab-ca", "-addext", "basicConstraints=critical,CA:TRUE",
    ], check=True, capture_output=True)
    subprocess.run([
        "openssl", "req", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr),
        "-subj", "/CN=127.0.0.1",
    ], check=True, capture_output=True)
    subprocess.run([
        "openssl", "x509", "-req", "-in", str(srv_csr),
        "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
        "-out", str(srv_crt), "-days", "1", "-extfile", str(ext),
    ], check=True, capture_output=True)
    return ca_crt, srv_crt, srv_key


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: live_auth_lab.py CERT_DIR MODE_FILE READY_FILE AUDIENCE", file=sys.stderr)
        return 2
    cert_dir = pathlib.Path(sys.argv[1])
    mode_file = pathlib.Path(sys.argv[2])
    ready_file = pathlib.Path(sys.argv[3])
    audience = sys.argv[4]

    ca_crt, srv_crt, srv_key = gen_tls(cert_dir)
    mode_file.write_text("normal\n", encoding="utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def read_mode(self) -> str:
            try:
                return mode_file.read_text(encoding="utf-8").strip()
            except OSError:
                return "normal"

        def reply(self, obj: dict, code: int = 200) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path != "/health" or "authorization" in self.headers:
                self.reply({"error": "bad_request"}, 400)
                return
            mode = self.read_mode()
            storage = "sealed-file" if mode == "fallback" else "ssdb-grid"
            self.reply({
                "status": "ok",
                "trust_domain": "arcum.local",
                "bootstrapped": True,
                "posture": "normal",
                "storage": storage,
            })

        def do_POST(self) -> None:
            mode = self.read_mode()
            length = int(self.headers.get("content-length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                self.reply({"error": "invalid_json"}, 400)
                return
            auth_hdr = self.headers.get("authorization")
            res_hdr = self.headers.get("resource")
            dpop_hdr = self.headers.get("dpop")
            if auth_hdr != "Bearer at_hz334_live" or res_hdr != audience or not dpop_hdr:
                self.reply({"error": "unauthenticated"}, 401)
                return
            if self.path == "/v1/oauth/introspect":
                if data != {"token": "at_hz334_live"}:
                    self.reply({"error": "bad_request"}, 400)
                    return
                if mode == "revoked":
                    self.reply({"active": False})
                    return
                scope = "mcp.horizon.catalogue.publish" if mode == "wrong-scope" else "mcp.horizon.catalogue.read"
                aud = ["https://outside.example.test/catalogue"] if mode == "wrong-audience" else [audience]
                self.reply({
                    "active": True,
                    "tenant": "owner",
                    "principal_id": "terminal-v4",
                    "scope": scope,
                    "exp": int(time.time()) + 180,
                    "aud": aud,
                })
                return
            if self.path == "/v1/authorize":
                action = data.get("action", "")
                resource = data.get("resource", "")
                if mode == "revoked":
                    self.reply({"error": "unauthenticated"}, 401)
                    return
                self.reply({
                    "id": "dec_hz334_live",
                    "effect": "allow",
                    "policy_version": "v1",
                    "action": action,
                    "resource": resource,
                    "tenant": "owner",
                    "obligations": [],
                    "reason": "hz334-live-lab-policy",
                    "cache_ms": 60000,
                })
                return
            self.reply({"error": "not_found"}, 404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    ready_file.write_text(f"https://127.0.0.1:{port}\n{ca_crt}\n", encoding="utf-8")

    def stop_handler(_signum, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    try:
        server.serve_forever(poll_interval=0.1)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
