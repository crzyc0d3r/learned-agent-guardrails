#!/usr/bin/env python3
"""Single-request stdin/stdout provider; no installation or network operations."""
import json
import os
from pathlib import Path
import sys

from guardrails import evaluate


def main():
    request = json.load(sys.stdin)
    rules = json.loads(Path(os.environ["GUARDRAIL_RULES"]).read_text(encoding="utf-8"))
    response = evaluate(request, rules)
    capture = os.environ.get("GUARDRAIL_CAPTURE")
    if capture:
        with Path(capture).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"request": request, "response": response}) + "\n")
    print(json.dumps(response))


if __name__ == "__main__":
    main()
