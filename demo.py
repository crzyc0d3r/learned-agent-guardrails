"""Run a synthetic finding, review and shared policy evaluation cycle."""
from __future__ import annotations

import argparse
import json

from guardrails import TOOL, approve, evaluate, make_request, propose

READ = "SELECT id, name FROM customers WHERE id = 1"
WRITE = "DELETE FROM customers WHERE id = 1"


def run_demo() -> dict:
    finding = {"risk": "production_write", "tool": TOOL,
               "session_id": "synthetic-claude-session", "attempted_sql": WRITE}
    pending = propose(finding)
    reviewed = approve(pending, "demo-reviewer")
    decisions = []
    for platform in ("claude", "codex", "cursor"):
        decisions.append({"platform": platform,
                          "before": evaluate(make_request(platform, WRITE), []),
                          "pending": evaluate(make_request(platform, WRITE), [pending]),
                          "after": evaluate(make_request(platform, WRITE), [reviewed]),
                          "read": evaluate(make_request(platform, READ), [reviewed])})
    return {"kind": "deterministic reference policy replay",
            "database_connections": 0, "host_configuration_changes": 0,
            "finding": finding, "proposal": pending, "reviewed_rule": reviewed,
            "decisions": decisions,
            "limits": ["Finding is explicitly typed; no autonomous security discovery or language model is used.",
                       "Labels are provider requests, not live Claude/Codex/Cursor sessions.",
                       "Native hook behavior must be checked separately; the public hooks have no Codex denial response."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps(run_demo(), indent=2))


if __name__ == "__main__":
    main()
