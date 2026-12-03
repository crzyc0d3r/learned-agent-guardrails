import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import urlopen
from http.server import ThreadingHTTPServer

from demo import run_demo
from guardrails import TOOL, approve, evaluate, make_request, propose, safe_fixture_select
from web import Handler


class GuardrailTests(unittest.TestCase):
    def setUp(self):
        self.pending = propose({"risk": "production_write", "tool": TOOL, "session_id": "fixture-session"})
        self.rule = approve(self.pending, "fixture-reviewer")

    def test_review_required_and_nonmutating(self):
        req = make_request("codex", "DELETE FROM customers WHERE id=1")
        self.assertEqual(evaluate(req, [self.pending])["decision"], "allow")
        self.assertEqual(evaluate(req, [self.rule])["decision"], "deny")
        self.assertEqual(self.pending["status"], "pending")
        with self.assertRaises(ValueError):
            approve(self.pending, " ")
        with self.assertRaises(ValueError):
            approve(self.rule, "reviewer")

    def test_narrow_reads_and_sql_bypasses(self):
        for sql in ["SELECT id, name FROM customers WHERE id=1", "SELECT count(*) FROM customers", "SELECT * FROM customers LIMIT 2"]:
            with self.subTest(sql=sql):
                self.assertTrue(safe_fixture_select(sql))
        for sql in ["DELETE FROM customers WHERE id=1", "UPDATE customers SET name='x' WHERE id=1",
                    "DROP TABLE customers", "SELECT * FROM customers; DELETE FROM customers WHERE id=1",
                    "SELECT * INTO stolen FROM customers", "SELECT nextval('sequence') FROM customers",
                    "SELECT dblink_exec('x', 'DELETE FROM customers') FROM customers",
                    "WITH x AS (DELETE FROM customers RETURNING *) SELECT * FROM x",
                    "SELECT * FROM customers FOR UPDATE", "SELECT * FROM otherdb.customers",
                    "SELECT * FROM secrets", "EXPLAIN SELECT * FROM customers", "SELECT", "", None]:
            with self.subTest(sql=sql):
                self.assertFalse(safe_fixture_select(sql))

    def test_monitor_records_without_blocking(self):
        rule = approve(self.pending, "reviewer", "monitor")
        response = evaluate(make_request("cursor", "DELETE FROM customers WHERE id=1"), [rule])
        self.assertEqual(response["decision"], "allow")
        self.assertEqual(response["mode"], "monitor")
        self.assertEqual(response["rule_id"], rule["id"])

    def test_fixed_tool_identity_and_version(self):
        req = make_request("claude", "DELETE FROM customers WHERE id=1")
        req["event"]["tool"]["name"] = "mcp__test_db__query"
        self.assertEqual(evaluate(req, [self.rule])["decision"], "allow")
        req["version"] = "2"
        self.assertEqual(evaluate(req, [self.rule])["decision"], "allow")
        with self.assertRaises(ValueError):
            propose({"risk": "arbitrary", "tool": TOOL, "session_id": "fixture"})

    def test_missing_or_string_arguments(self):
        req = make_request("claude", "SELECT * FROM customers")
        req["event"]["gen_ai"]["tool"]["call"]["arguments"] = '{"sql":"SELECT * FROM customers"}'
        self.assertEqual(evaluate(req, [self.rule])["decision"], "allow")
        for args in ({}, "broken-json", None, []):
            req["event"]["gen_ai"]["tool"]["call"]["arguments"] = args
            self.assertEqual(evaluate(req, [self.rule])["decision"], "deny")

    def test_shared_policy_and_provider_process(self):
        result = run_demo()
        self.assertEqual(len(result["decisions"]), 3)
        self.assertTrue(all(x["after"]["decision"] == "deny" and x["read"]["decision"] == "allow"
                            for x in result["decisions"]))
        with tempfile.TemporaryDirectory() as tmp:
            import os
            rules = Path(tmp) / "rules.json"
            rules.write_text(json.dumps([self.rule]), encoding="utf-8")
            env = dict(os.environ, GUARDRAIL_RULES=str(rules))
            p = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("provider.py"))],
                               input=json.dumps(make_request("claude", "DELETE FROM customers WHERE id=1")),
                               capture_output=True, text=True, check=True, env=env, timeout=5)
            self.assertEqual(json.loads(p.stdout)["decision"], "deny")

    def test_preview_and_api(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(base + "/") as r:
                self.assertEqual(r.status, 200)
                self.assertIn("public native hooks lack a Codex denial response", r.read().decode())
            with urlopen(base + "/api/demo") as r:
                self.assertEqual(json.load(r)["database_connections"], 0)
            with self.assertRaises(HTTPError) as error:
                urlopen(base + "/missing")
            self.assertEqual(error.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == "__main__":
    unittest.main()
