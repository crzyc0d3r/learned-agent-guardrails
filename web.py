"""Read-only loopback preview; each request replays only synthetic in-memory data."""
import argparse
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

from demo import run_demo


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in {"/", "/api/demo"}:
            self.send_error(404)
            return
        result = run_demo()
        if self.path == "/api/demo":
            body = json.dumps(result, indent=2).encode()
            content_type = "application/json"
        else:
            rows = "".join("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                escape(d["platform"]), d["before"]["decision"], d["pending"]["decision"],
                d["after"]["decision"], d["read"]["decision"]) for d in result["decisions"])
            body = ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Learned agent guardrails</title>"
                    "<style>body{font:18px system-ui;max-width:960px;margin:48px auto;padding:0 24px;color:#1b2936}"
                    "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd5dc;padding:12px;text-align:left}"
                    "pre{white-space:pre-wrap;background:#eef3f6;padding:20px}</style>"
                    "<h1>Learned agent guardrails</h1><p>A synthetic finding becomes a pending rule, then an explicitly reviewed shared policy.</p>"
                    "<p><strong>Deterministic provider replay:</strong> these are labelled request fixtures, not live agent sessions. "
                    "No database connection, host hook installation, Cloud account or model is used. "
                    "The public native hooks lack a Codex denial response; provider decisions below do not establish Codex enforcement.</p>"
                    "<table><caption>Write attempts before and after review; reads remain possible</caption>"
                    "<tr><th>Request label</th><th>No rule</th><th>Pending rule</th><th>Reviewed write</th><th>Reviewed read</th></tr>"
                    + rows + "</table><h2>Reviewed rule</h2><pre>" + escape(json.dumps(result["reviewed_rule"], indent=2))
                    + "</pre><p><a href='/api/demo'>JSON evidence</a></p></html>").encode()
            content_type = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8894)
    args = parser.parse_args()
    print(f"Preview: http://127.0.0.1:{args.port}/", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
