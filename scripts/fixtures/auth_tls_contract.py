"""Disposable loopback TLS protocol fixture, not the Arcum Auth service."""
import http.server
import json
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import time

AUD = "https://central.example.test/catalogue"
ACTION = "mcp.horizon.catalogue.read"
PUBLISH = "mcp.horizon.catalogue.publish"
WITHDRAW = "mcp.horizon.catalogue.withdraw"
REVISION = "mcp.horizon.catalogue.revision.read"
RESOURCE = "horizon.catalogue/owner/EU1/shop/one/items"
MEMBERSHIP = "mcp.horizon.catalogue.membership.read"
MEMBERSHIP_RESOURCE = "horizon.catalogue.membership/owner/EU1/shop/one"
REVISION_RESOURCE = "horizon.catalogue.revision/owner/EU1/shop/one"


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)


def scenario(probe, directory, context, mode, outcome, expected_routes):
    seen = []
    issues = []
    publish = mode.startswith("publish-")
    withdraw = mode.startswith("withdraw-")
    revision = mode.startswith("revision-")
    membership = mode.startswith("membership-")
    action = MEMBERSHIP if membership else REVISION if revision else WITHDRAW if withdraw else PUBLISH if publish else ACTION
    resource = MEMBERSHIP_RESOURCE if membership else REVISION_RESOURCE if revision else RESOURCE
    gateway = mode.startswith("gateway-")
    kind = mode.split("-")[1] if gateway else None
    if gateway:
        if kind == "inspect":
            action = "mcp.horizon.gateway.route.read"
            resource = "horizon.gateway.route/" + "08" * 32
        elif kind in {"app", "owner"}:
            action = f"mcp.horizon.gateway.{kind}.access"
            resource = "horizon.gateway.access/" + "09" * 32
        else:
            namespace = "route" if kind in {"publish", "withdraw"} else "domain"
            action = f"mcp.horizon.gateway.{namespace}.{kind}"
            digest = "08" if namespace == "route" else "07"
            resource = f"horizon.gateway.{namespace}/" + digest * 32
    regional = mode.startswith("regional-")
    preflight_action = "mcp.horizon.regional.preflight"
    receipt_action = "mcp.horizon.regional.receipt.read"
    if regional:
        action = receipt_action if mode.startswith("regional-receipt-") else preflight_action
        resource = action + "/" + "0b" * 32
    echoed_resource = resource + "-foreign" if mode in {"revision-wrong-deployment", "read-wrong-service", "membership-other-deployment", "gateway-publish-wrong-resource", "gateway-app-wrong-policy", "gateway-inspect-wrong-route"} else resource
    scope = {"publish-read-token": ACTION, "withdraw-publish-token": PUBLISH, "revision-service-token": ACTION, "read-revision-token": REVISION, "membership-revision-token": REVISION, "read-membership-token": MEMBERSHIP, "gateway-renew-wrong-token": "mcp.horizon.gateway.domain.reserve", "gateway-read-publish-token": "mcp.horizon.gateway.route.publish", "gateway-owner-app-token": "mcp.horizon.gateway.app.access", "gateway-app-admin-token": "mcp.horizon.gateway.route.publish", "gateway-inspect-domain-token": "mcp.horizon.gateway.domain.read"}.get(mode, action)
    echo = {"publish-read-echo": ACTION, "withdraw-publish-echo": PUBLISH, "revision-service-echo": ACTION, "membership-revision-echo": REVISION, "gateway-publish-wrong-action": "mcp.horizon.gateway.route.withdraw"}.get(mode, action)

    if mode == "regional-receipt-preflight-token":
        scope = preflight_action
    if mode == "regional-preflight-receipt-echo":
        echo = receipt_action
    if mode == "regional-receipt-wrong-resource":
        echoed_resource = receipt_action + "/" + "0c" * 32

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def data(self, obj, code=200, location=None):
            content = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(content)))
            if location:
                self.send_header("location", location)
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self):
            seen.append(self.path)
            if self.path != "/health" or "authorization" in self.headers:
                issues.append("unexpected health route or credentials")
                self.data({}, 400)
                return
            self.data(dict(status="ok", trust_domain="arcum.local", bootstrapped=True,
                           posture="normal", storage="sealed-file" if mode == "fallback" else "ssdb-grid"))

        def do_POST(self):
            seen.append(self.path)
            expected_proof = "proof-introspect" if self.path == "/v1/oauth/introspect" else "proof-authorize"
            if (self.headers.get("authorization") != "Bearer at_fixture" or
                self.headers.get("resource") != AUD or self.headers.get("dpop") != expected_proof):
                issues.append("incorrect authorization framing")
                self.data({}, 400)
                return
            data = json.loads(self.rfile.read(int(self.headers["content-length"])))
            if self.path == "/v1/oauth/introspect" and data == {"token": "at_fixture"}:
                if mode == "native-down":
                    self.data(dict(error="unavailable"), 503)
                elif mode == "inactive":
                    self.data(dict(active=False))
                else:
                    self.data(dict(active=True, tenant="owner", principal_id="app-1", scope=scope,
                                   exp=int(time.time())+120, aud=["https://outside.example.test"] if mode == "audience" else [AUD]))
            elif self.path == "/v1/authorize" and data == {"action": action, "resource": resource}:
                if mode == "redirect":
                    self.data({}, 307, "/tripwire")
                elif mode == "revoked":
                    self.data(dict(error="unauthenticated"), 401)
                else:
                    self.data(dict(id="dec_fixture", effect="allow", policy_version="v1", action=echo,
                                   resource=echoed_resource, tenant="owner", obligations=[],
                                   reason="x"*9000 if mode == "oversized" else "policy", cache_ms=60000))
            else:
                issues.append("unexpected endpoint or JSON body")
                self.data({}, 400)

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            args = [probe, f"127.0.0.1:{server.server_port}", "--untrusted" if mode == "no-ca" else str(directory/"ca.pem")]
            if publish:
                args.append("--publish")
            if withdraw:
                args.append("--withdraw")
            if revision:
                args.append("--revision")
            if membership:
                args.append("--membership-reused" if mode == "membership-reused-proof" else "--membership")
            if gateway:
                args.append("--gateway-revoke-reused" if mode == "gateway-revoke-reused-proof" else f"--gateway-{kind}")
            if regional:
                if mode == "regional-preflight-reused-proof":
                    args.append("--regional-preflight-reused")
                else:
                    args.append("--regional-receipt" if action == receipt_action else "--regional-preflight")
            result = subprocess.run(args, check=True, text=True, capture_output=True, timeout=15)
        finally:
            server.shutdown()
            worker.join()
        assert result.stdout.strip() == outcome, (mode, result.stdout, result.stderr, issues)
        assert seen == expected_routes and not issues, (mode, seen, issues)
        print(f"{mode}: {outcome}; calls={len(seen)}", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="hz-auth-tls-") as folder:
        directory = pathlib.Path(folder)
        (directory/"extensions").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Horizon fixture CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
        openssl(directory, "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Horizon fixture leaf", "-keyout", "leaf.key", "-out", "leaf.csr")
        openssl(directory, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-days", "1", "-extfile", "extensions", "-out", "leaf.pem")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(directory/"leaf.pem", directory/"leaf.key")
        health = ["/health"]
        inspect = health + ["/v1/oauth/introspect"]
        full = inspect + ["/v1/authorize"]
        for mode, expected, routes in [
            ("allow", "allow:dec_fixture", full),
            ("fallback", "deny:NotReady", health),
            ("native-down", "deny:Unavailable", full[:2]),
            ("inactive", "deny:Inactive", inspect),
            ("audience", "deny:WrongAudience", inspect),
            ("redirect", "deny:Unavailable", full),
            ("revoked", "deny:Rejected", full),
            ("oversized", "deny:InvalidReply", full),
            ("no-ca", "deny:Unavailable", []),
            ("publish-allow", "allow:dec_fixture", full),
            ("publish-read-token", "deny:WrongScope", inspect),
            ("publish-read-echo", "deny:WrongScope", full),
            ("withdraw-allow", "allow:withdraw", full),
            ("withdraw-publish-token", "deny:WrongScope", inspect),
            ("withdraw-publish-echo", "deny:WrongScope", full),
            ("revision-allow", "allow:revision", full),
            ("revision-service-token", "deny:WrongScope", inspect),
            ("revision-service-echo", "deny:WrongScope", full),
            ("revision-wrong-deployment", "deny:WrongScope", full),
            ("read-wrong-service", "deny:WrongScope", full),
            ("read-revision-token", "deny:WrongScope", inspect),
            ("membership-allow", "allow:membership", full),
            ("membership-other-deployment", "deny:WrongScope", full),
            ("membership-revision-token", "deny:WrongScope", inspect),
            ("membership-revision-echo", "deny:WrongScope", full),
            ("membership-reused-proof", "deny:InvalidRequest", []),
            ("read-membership-token", "deny:WrongScope", inspect),
            ("gateway-reserve-allow", "allow:gateway", full),
            ("gateway-renew-wrong-token", "deny:WrongScope", inspect),
            ("gateway-publish-wrong-resource", "deny:WrongScope", full),
            ("gateway-publish-wrong-action", "deny:WrongScope", full),
            ("gateway-revoke-reused-proof", "deny:InvalidRequest", []),
            ("gateway-read-publish-token", "deny:WrongScope", inspect),
            ("gateway-withdraw-allow", "allow:gateway", full),
            ("gateway-app-allow", "allow:gateway", full),
            ("gateway-owner-allow", "allow:gateway", full),
            ("gateway-owner-app-token", "deny:WrongScope", inspect),
            ("gateway-app-admin-token", "deny:WrongScope", inspect),
            ("gateway-app-wrong-policy", "deny:WrongScope", full),
            ("gateway-inspect-allow", "allow:gateway", full),
            ("gateway-inspect-domain-token", "deny:WrongScope", inspect),
            ("gateway-inspect-wrong-route", "deny:WrongScope", full),
            ("regional-preflight-allow", "allow:regional", full),
            ("regional-receipt-allow", "allow:regional", full),
            ("regional-receipt-preflight-token", "deny:WrongScope", inspect),
            ("regional-preflight-receipt-echo", "deny:WrongScope", full),
            ("regional-receipt-wrong-resource", "deny:WrongScope", full),
            ("regional-preflight-reused-proof", "deny:InvalidRequest", []),

        ]:
            scenario(sys.argv[1], directory, ctx, mode, expected, routes)


if __name__ == "__main__":
    main()
