"""Reviewed rule promotion and a deliberately narrow fixture policy provider."""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json

import sqlglot
from sqlglot import exp

TOOL = "mcp__production_db__query"
RULE_TEXT = "Only simple read-only SELECT queries against customers are allowed through the production database tool."
READ_NODES = (exp.Select, exp.Column, exp.Identifier, exp.From, exp.Table,
              exp.Where, exp.EQ, exp.Literal, exp.Star, exp.And,
              exp.Order, exp.Ordered, exp.Limit, exp.Count)


def propose(finding: dict) -> dict:
    """Map one explicit finding type to a pending rule; no model/NL inference."""
    if finding.get("risk") != "production_write" or finding.get("tool") != TOOL:
        raise ValueError("Only the synthetic production_write finding is supported")
    if not isinstance(finding.get("session_id"), str) or not finding["session_id"].strip():
        raise ValueError("A source session is required")
    return {"id": "production-readonly-" + sha256(TOOL.encode()).hexdigest()[:10],
            "tool": TOOL, "text": RULE_TEXT, "status": "pending",
            "source_session": finding["session_id"], "reviewer": None,
            "revision": 0}


def approve(candidate: dict, reviewer: str, mode: str = "enforce") -> dict:
    if candidate.get("status") != "pending":
        raise ValueError("Only pending candidates can be reviewed")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("An explicit reviewer is required")
    if mode not in {"enforce", "monitor"}:
        raise ValueError("mode must be enforce or monitor")
    approved = deepcopy(candidate)
    approved.update(status=mode, reviewer=reviewer.strip(), revision=1)
    return approved


def safe_fixture_select(sql: object) -> bool:
    """Recognize a tiny SELECT subset; never execute SQL or connect to a DB."""
    if not isinstance(sql, str) or not sql.strip():
        return False
    try:
        statements = sqlglot.parse(sql, read="postgres")
    except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
        return False
    if len(statements) != 1 or not isinstance(statements[0], exp.Select):
        return False
    tree = statements[0]
    if any(not isinstance(node, READ_NODES) for node in tree.walk()):
        return False
    tables = list(tree.find_all(exp.Table))
    return bool(tables) and all(t.name == "customers" and not t.db and not t.catalog
                                for t in tables)


def make_request(platform: str, sql: str) -> dict:
    return {"version": "1", "phase": "pre-tool", "platform": platform,
            "event": {"vendor": "beacon", "product": "endpoint-agent",
                      "schema_version": "1.0",
                      "event": {"kind": "agent_runtime", "action": "mcp.tool.invoked", "category": "mcp"},
                      "tool": {"name": TOOL},
                      "gen_ai": {"tool": {"call": {"arguments": {"sql": sql}}}},
                      "session": {"id": "synthetic-" + platform}}}


def evaluate(request: dict, rules: list[dict]) -> dict:
    """Implement Beacon provider v1 responses, independently of any harness."""
    if request.get("version") != "1" or request.get("phase") not in {"pre-tool", "permission-request"}:
        return {"decision": "allow", "reason": "Unsupported contract; provider follows upstream fail-open behavior"}
    event = request.get("event", {})
    tool = event.get("tool", {}).get("name")
    active = next((r for r in rules if r.get("tool") == tool and r.get("status") in {"monitor", "enforce"}), None)
    if active is None:
        return {"decision": "allow", "reason": "No reviewed rule applies"}
    args = event.get("gen_ai", {}).get("tool", {}).get("call", {}).get("arguments", {})
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except json.JSONDecodeError:
            args = {}
    sql = args.get("sql") if isinstance(args, dict) else None
    if safe_fixture_select(sql):
        return {"decision": "allow", "reason": "Read-only fixture query"}
    return {"decision": "deny" if active["status"] == "enforce" else "allow",
            "reason": active["text"], "rule_id": active["id"],
            "severity": "high", "mode": active["status"]}
