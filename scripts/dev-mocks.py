"""HTTPS upstreams for the dev stack, started by scripts/dev-mocks.sh (local testing only).

Usage: python3 -I dev-mocks.py mcp|echo PORT TLS_DIR REPO_ROOT
  mcp   the fixture MCP server (tests/adversarial/fixtures/mcp_upstream.py, mode normal) at /mcp.
  echo  answers JSON with the method, path, body and the Authorization header it received, so a relay test can see
        that the gateway injected the key and redacted it on the way back. Logs only the header's length.
"""
import importlib.util
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

kind, port, tls_dir, root = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]


class Echo(BaseHTTPRequestHandler):
    def _go(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode(errors="replace") if n else ""
        auth = self.headers.get("authorization") or ""
        print(f"echo: {self.command} {self.path} authorization_len={len(auth)}", flush=True)
        out = json.dumps({"method": self.command, "path": self.path, "authorization": auth, "body": body}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _go

    def log_message(self, *a):
        pass


if kind == "mcp":
    spec = importlib.util.spec_from_file_location("mcp_upstream", os.path.join(root, "tests/adversarial/fixtures/mcp_upstream.py"))
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    # The fixture's header log would hold the injected credential: send it nowhere.
    handler = fixture.make_handler("normal", os.devnull, "http://127.0.0.1:1/never")
else:
    handler = Echo

server = ThreadingHTTPServer(("127.0.0.1", port), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(tls_dir, "chain.pem"), os.path.join(tls_dir, "leaf.key"))
server.socket = ctx.wrap_socket(server.socket, server_side=True)
print(f"dev-mocks: {kind} on https://127.0.0.1:{port}{'/mcp' if kind == 'mcp' else ''}", flush=True)
server.serve_forever()
