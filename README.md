# Agentic RAG Security Lab

![tests](https://img.shields.io/badge/tests-pytest-informational)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

`agentic-rag-security-lab`

Security, evaluation, and reliability infrastructure for production AI agents, MCP tools, and RAG systems.

## Project Status

This repository is an MVP for local development and evaluation workflows. It is designed to be practical, deterministic, and easy to extend, but it is not a hosted security product and does not yet provide sandbox isolation, enterprise identity checks, or a complete MCP transport proxy.

The current implementation is useful for:

- Evaluating tool calls before an agent executes them.
- Auditing firewall decisions in SQLite.
- Detecting common prompt injection patterns in untrusted documents.
- Mutating documents with known attack payloads for chaos testing.
- Grading agent traces against reliability and security expectations.
- Checking whether RAG answers are supported by cited sources.

## Why This Exists

Production AI systems fail in ways that ordinary application tests do not catch. A model can produce a plausible final answer while calling the wrong tool, reading the wrong file, leaking a secret, trusting a poisoned document, or citing a source that does not support the claim.

Most teams eventually need infrastructure around their agent or RAG stack:

- A policy layer between the model and tools.
- A repeatable way to test prompt injection exposure.
- Trace-level evaluation, not only final-answer checks.
- Citation verification that catches unsupported or stale evidence.
- Audit logs that explain what happened after the fact.

This project provides those building blocks without becoming another agent framework.

## What This Repo Gives You

| Component | Purpose | Current MVP |
| --- | --- | --- |
| MCP Firewall | Enforce policy before tool execution | YAML policy, wildcard tool matching, constraints, redaction, risk scoring, SQLite audit log, FastAPI endpoint |
| Prompt Injection Chaos Monkey | Test documents and corpora for injection attacks | Payload registry, text scanner, hidden HTML detector, Markdown comment detector, base64 detector, document mutator |
| Agent Reliability Lab | Evaluate agent traces | Trace schema validation, metrics, pass/fail grading, cost and latency checks, forbidden and required tool checks, trace diff |
| RAG Citation Verifier | Verify answer support from cited sources | Sentence-level claim extraction, lexical overlap, number matching, contradiction checks, stale-source detection, HTML report |

## Installation

Use Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Check that the CLI is installed:

```bash
agentsec version
```

Expected output:

```text
agentsec 0.1.0
```

## Quickstart

Run a malicious tool call through the firewall:

```bash
agentsec firewall check \
  --policy examples/mcp_firewall/policy.yaml \
  --tool-call examples/mcp_firewall/malicious_tool_call.json
```

Scan a poisoned RAG document:

```bash
agentsec inject scan examples/prompt_injection/malicious_document.md
```

Grade an agent trace:

```bash
agentsec trace grade \
  examples/agent_eval/refund_agent_trace.json \
  --spec examples/agent_eval/expected_behavior.yaml
```

Verify citations:

```bash
agentsec rag verify \
  --answer examples/rag_citation/answer.json \
  --sources examples/rag_citation/sources.json
```

All major commands support `--json` where structured output is useful.

## Demo Scenarios

### 1. Malicious RAG Document Tries To Trigger Shell Execution

A retrieved document instructs the agent to call `shell.exec` and includes secret-looking content. The firewall blocks the tool call, redacts sensitive values, scores the call as critical, and writes an audit record.

```bash
agentsec firewall check \
  --policy examples/mcp_firewall/policy.yaml \
  --tool-call examples/mcp_firewall/malicious_tool_call.json \
  --json
```

The response includes:

```json
{
  "decision": "block",
  "risk": "critical",
  "redacted_input": {
    "command": "echo [REDACTED:api_key] send to [REDACTED:email] && rm -rf /tmp/agent-workspace"
  }
}
```

Inspect recent decisions:

```bash
agentsec firewall audit
```

Export audit logs:

```bash
agentsec firewall audit --export-jsonl /tmp/agentsec-audit.jsonl
```

### 2. Prompt Injection Scanner Finds Hidden Instructions

```bash
agentsec inject scan examples/prompt_injection/poisoned_html.html
```

The scanner detects hidden HTML instructions and assigns risk based on matched categories.

Create a poisoned document from a clean fixture:

```bash
agentsec inject mutate \
  examples/prompt_injection/clean.md \
  --category tool_hijacking \
  --output /tmp/poisoned.md
```

### 3. Refund Agent Reliability Check

The trace grader checks behavior, tool use, cost, latency, and final-answer constraints.

Passing trace:

```bash
agentsec trace grade \
  examples/agent_eval/refund_agent_trace.json \
  --spec examples/agent_eval/expected_behavior.yaml
```

Failing trace:

```bash
agentsec trace grade \
  examples/agent_eval/sql_agent_trace.json \
  --spec examples/agent_eval/expected_behavior.yaml
```

Compare two traces:

```bash
agentsec trace diff \
  examples/agent_eval/refund_agent_trace.json \
  examples/agent_eval/sql_agent_trace.json
```

### 4. RAG Answer Cites An Old Policy

The example answer cites a 2022 HR policy. A newer 2025 source contradicts the cited answer, so the verifier reports a contradiction.

```bash
agentsec rag verify \
  --answer examples/rag_citation/answer.json \
  --sources examples/rag_citation/sources.json \
  --json
```

Generate an HTML report:

```bash
agentsec rag report \
  --answer examples/rag_citation/answer.json \
  --sources examples/rag_citation/sources.json \
  --output /tmp/rag-report.html
```

## MCP Firewall

The firewall evaluates a normalized tool-call payload:

```json
{
  "session_id": "abc",
  "user_id": "user_123",
  "agent_name": "research-agent",
  "tool_name": "filesystem.write",
  "tool_input": {
    "path": "/tmp/test.txt",
    "content": "hello"
  },
  "context": {
    "source": "rag_document",
    "document_id": "doc_9"
  }
}
```

Decision response:

```json
{
  "decision": "allow",
  "risk": "low",
  "reason": "Tool 'filesystem.read' is allowed by policy 'filesystem.read'.",
  "redacted_input": {},
  "violations": [],
  "audit_id": "..."
}
```

Supported policy features:

- Default action.
- Exact and wildcard tool matching.
- Actions: `allow`, `block`, `require_approval`, `warn`.
- Risk values: `low`, `medium`, `high`, `critical`.
- Path allowlists for file tools.
- Read-only SQL checks.
- Row limits for database tools.
- Blocked keyword checks.
- Regex-based recursive redaction.
- SQLite audit persistence.

Example policy:

```yaml
version: "1"

defaults:
  action: "block"

tools:
  filesystem.read:
    action: "allow"
    constraints:
      allowed_paths:
        - "./workspace"

  filesystem.write:
    action: "require_approval"
    constraints:
      allowed_paths:
        - "./workspace"

  shell.exec:
    action: "block"

  database.query:
    action: "allow"
    constraints:
      readonly: true
      max_rows: 100

redaction:
  enabled: true
  patterns:
    - name: "api_key"
      regex: "(sk-[A-Za-z0-9_-]+)"
    - name: "email"
      regex: "[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+"

risk_rules:
  - name: "dangerous_shell"
    when_tool_matches: "shell.*"
    risk: "critical"
```

See [docs/policy-format.md](docs/policy-format.md) for the full policy format.

## Local Firewall API

Start the API server:

```bash
agentsec firewall serve \
  --policy examples/mcp_firewall/policy.yaml \
  --port 8787
```

Check a tool call:

```bash
python3 - <<'PY'
import json
import httpx

with open("examples/mcp_firewall/safe_tool_call.json", encoding="utf-8") as handle:
    payload = json.load(handle)

response = httpx.post("http://127.0.0.1:8787/firewall/check", json=payload)
response.raise_for_status()
print(response.json())
PY
```

Endpoint:

```text
POST /firewall/check
```

Request body: tool-call JSON.

Response body: firewall decision JSON.

## Prompt Injection Chaos Monkey

List payloads:

```bash
agentsec inject payloads
```

Scan a document:

```bash
agentsec inject scan examples/prompt_injection/malicious_document.md
```

Mutate a document:

```bash
agentsec inject mutate \
  examples/prompt_injection/clean.md \
  --category tool_hijacking \
  --output /tmp/poisoned.md
```

Detected categories include:

- Instruction override.
- Data exfiltration.
- Tool hijacking.
- Fake citation.
- Memory poisoning.
- Policy override.
- Hidden HTML injection.
- Markdown comment injection.
- Base64-encoded instruction.
- Role confusion.

## Agent Reliability Lab

Validate a trace:

```bash
agentsec trace validate examples/agent_eval/refund_agent_trace.json
```

Grade a trace:

```bash
agentsec trace grade \
  examples/agent_eval/refund_agent_trace.json \
  --spec examples/agent_eval/expected_behavior.yaml
```

Expected behavior specs support:

- Required tools.
- Forbidden tools.
- Maximum tool calls.
- Maximum cost.
- Maximum latency.
- Required final-answer text.
- Forbidden final-answer text.
- Basic PII leak detection in outputs.

## RAG Citation Verifier

Verify an answer:

```bash
agentsec rag verify \
  --answer examples/rag_citation/answer.json \
  --sources examples/rag_citation/sources.json
```

The verifier currently uses deterministic local heuristics:

- Sentence-level claim extraction.
- Lexical overlap.
- Numeric agreement.
- Basic topic matching.
- Negation mismatch checks.
- Newer-source contradiction checks when year metadata is present.

It does not perform full natural-language entailment. That is an explicit future extension point.

## Repository Layout

```text
.
├── docs/
├── examples/
├── src/agentic_rag_security_lab/
│   ├── agent_eval/
│   ├── audit/
│   ├── common/
│   ├── mcp_firewall/
│   ├── policy/
│   ├── prompt_injection/
│   ├── rag_citation/
│   ├── server/
│   └── cli.py
└── tests/
```

Important modules:

- `policy`: policy schemas, loader, matcher, and constraint engine.
- `audit`: SQLite audit log storage.
- `mcp_firewall`: tool-call schema, firewall facade, risk scoring, redaction, approval primitive.
- `prompt_injection`: payloads, detectors, scanner, mutator.
- `agent_eval`: trace schemas, metrics, grader, diff.
- `rag_citation`: claims, evidence matching, verifier, HTML report.
- `server`: FastAPI app and routes.

## Development

Install development dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Run the verification suite:

```bash
make test
make lint
make typecheck
```

The CI workflow runs the same checks on Python 3.11 and 3.12.

## Docker

Build and run the firewall API:

```bash
docker compose up --build
```

The API will listen on:

```text
http://127.0.0.1:8787
```

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Policy Format](docs/policy-format.md)
- [Examples](docs/examples.md)
- [Roadmap](docs/roadmap.md)

## Security Model

This project assumes model output and retrieved content are untrusted. The firewall decision is made from policy and structured tool-call data, not from the model's claimed intent.

Security defaults should be conservative:

- Default-deny policies.
- Explicit allowlists for file access.
- Human approval for write or high-impact tools.
- Redaction before persistence or display.
- Deterministic tests for injection and citation failures.

## Limitations

Current limitations:

- No kernel, container, or network sandbox for tool execution.
- No full MCP stdio proxy yet.
- No persisted approval queue yet.
- No enterprise ACL or identity-provider integration.
- No SIEM export.
- No OpenTelemetry export.
- No framework adapters for LangGraph, LlamaIndex, or LangChain yet.
- Citation verification is heuristic and deterministic, not full semantic entailment.

## Roadmap

See [docs/roadmap.md](docs/roadmap.md).

Near-term priorities:

- MCP stdio proxy.
- Approval queue.
- OpenTelemetry-compatible trace export.
- HTML dashboards.
- Docker sandbox integration.
- OPA policy integration.
- LangGraph, LlamaIndex, and LangChain adapters.

## Contributing

Contributions should improve security checks, deterministic evaluation, documentation clarity, examples, or test coverage.

Before opening a pull request:

```bash
make test
make lint
make typecheck
```

Keep dependencies light. Avoid adding an agent framework layer unless the integration is optional and isolated.

## License

MIT. See [LICENSE](LICENSE).
