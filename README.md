# Learned agent guardrails

Turn a security finding from one synthetic agent session into a reviewed policy that can evaluate requests labelled Claude Code, Codex and Cursor. The example separates proposing a rule from approving it: a pending finding never changes enforcement. One approved policy blocks a production-database write attempt while permitting a narrow read-only debugging query.

This is an independent, deterministic reference implementation of the review cycle, plus an executable provider for the public [Beacon policy-provider v1 contract](https://github.com/Asymptote-Labs/agent-beacon/tree/da444c336508a44edbb38fbe3b26793a8988186c/pkg/asymptoteobserve/policycontract). It does **not** reproduce Beacon Cloud's language-model security discovery, plain-English policy judgement, account synchronization or signed enforcement hooks. The `production_write` finding is explicitly supplied by the fixture and mapped to one predefined rule template. The CLI's review is scripted as `demo-reviewer`; a real operator would need to review the proposal separately.

## Run

Python 3.10 or newer:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -B -m unittest -v
.venv\Scripts\python -B demo.py
.venv\Scripts\python -B web.py --port 8894
```

Open <http://127.0.0.1:8894/> or <http://127.0.0.1:8894/api/demo>. Each request uses fresh in-memory rule data. It never connects to a database, executes SQL, installs hooks, modifies agent settings or contacts a service. No credentials are needed.

## What happens

1. A synthetic session reports a production-write finding.
2. A deterministic mapper proposes a pending rule with source-session provenance.
3. An explicit review promotes a copy to revision 1, in `monitor` or `enforce` mode.
4. Each labelled request reads the same approved rule. Pending rules have no effect; monitor rules return `allow` with the matching rule identifier; enforced writes return `deny`.
5. A SQL parser accepts only a small SELECT syntax subset against the fixture's `customers` table. Writes, multiple statements, CTEs, functions other than COUNT, SELECT INTO and locking reads are rejected. No statement is executed.

```mermaid
flowchart LR
    S[Synthetic completed session finding] --> P[Pending rule template]
    P --> R[Explicit review]
    R --> V[Shared reviewed policy revision]
    C[Claude labelled request] --> E[Provider evaluation]
    D[Codex labelled request] --> E
    U[Cursor labelled request] --> E
    V --> E
    E --> A[Allow fixture SELECT]
    E --> B[Deny fixture write]
    E --> J[Provider v1 JSON response]
```

## Provider contract and native boundaries

`provider.py` accepts one JSON request on stdin, loads reviewed rules from the JSON file named by `GUARDRAIL_RULES`, and prints one JSON response. `GUARDRAIL_CAPTURE` optionally appends fixture request/response evidence to a local JSONL file. The subprocess unit test exercises this complete interface. It is an independent provider, not a replacement hook installer.

Beacon's `BEACON_POLICY_PROVIDER` setting accepts an executable path without arguments. Direct integration therefore requires a suitable executable wrapper on Windows or an executable script with the correct interpreter on Unix. This project does not install or register that integration. The portable upstream hook also creates per-session logs under the user's Beacon directory even when given an explicit endpoint log path, so invoking it from the default example would have side effects outside this project.

**Measured during development with an isolated disposable environment and the public [v1.3.68 binary](https://github.com/Asymptote-Labs/agent-beacon/releases/tag/v1.3.68):** six actual provider requests/responses passed the upstream v1 JSON Schema. The provider allowed reads and denied writes for all three labels; the native hook returned a block for Claude and Cursor. The public hook returned no Codex block despite the provider's denial. The checked public source has no Codex case in its denial-response mapping. Consequently this project does **not** demonstrate native Codex enforcement. Beacon Cloud's separate signed enforcement path and its documented Codex behavior were not exercised. The native test harness is not part of this project; the included example remains read-only with respect to host agent settings.

## CODE MAP

| File | Responsibility and connection |
|---|---|
| `guardrails.py` | Explicit finding-to-template mapping, nonmutating review promotion, narrow SQL AST acceptance and v1 provider decisions. |
| `demo.py` | Synthetic three-label lifecycle replay with pending, reviewed write and reviewed read decisions. |
| `provider.py` | Reads one v1 request from stdin and rules from `GUARDRAIL_RULES`; emits one JSON decision. Optional capture is for fixture evidence only. |
| `web.py` | Read-only loopback HTML and JSON preview using `run_demo`; contains no JavaScript. |
| `test_guardrails.py` | Review boundaries, SQL bypass cases, fixed-tool scope, provider process and HTTP checks. |
| `requirements.txt` | Pinned SQL parser dependency. |
| `.gitignore` | Excludes caches, generated binaries, fixture rules/logs, artifacts and factory metadata. |

## Limits and trust boundaries

- This is a learning-workflow example, not a production security boundary. No autonomous learning or security quality is measured. The fixture does not ingest local conversation histories.
- Rule files, findings and reviewer identities are trusted local input. There is no authentication, durable approval service or policy synchronization. Nothing stops a local file owner from editing a rule.
- The exact tool name `mcp__production_db__query` identifies the fixture's production connection. Model-supplied environment labels are not used to authorize a different database. Other tool names are outside this policy's scope and are allowed. A shell or alternate tool can bypass it.
- SQL support is intentionally narrow and may reject harmless queries. The parser recognizes syntax, not database permissions, functions, views or execution effects. Database-native permissions remain necessary for real systems.
- The public upstream hook follows fail-open behavior: no provider, invalid output, provider failure or timeout permits the call. This reference does not change that behavior. A malformed request can fail the provider and therefore fail open upstream.
- The default labels show shared policy evaluation only. Live Claude Code, Codex, Cursor, Beacon Cloud, organization policies and free-plan limits are unverified. No claim is made that every built-in tool is protected.
- Upstream inspected: `da444c336508a44edbb38fbe3b26793a8988186c`; public portable binary: `v1.3.68`. See the upstream [guardrail documentation](https://github.com/Asymptote-Labs/agent-beacon/blob/da444c336508a44edbb38fbe3b26793a8988186c/docs/cloud/guardrails.mdx) and [hook policy client](https://github.com/Asymptote-Labs/agent-beacon/blob/da444c336508a44edbb38fbe3b26793a8988186c/cli/beacon-hooks/internal/policy/policy.go) for their actual contracts and limitations.
