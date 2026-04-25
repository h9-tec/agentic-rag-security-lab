# Architecture

Agentic RAG Security Lab is organized as local infrastructure around four workflows: tool-call enforcement, prompt injection testing, trace reliability evaluation, and RAG citation verification.

## System Architecture

The package uses a `src/` layout and keeps each product in a separate module:

- `common`: shared errors, logging, utility functions, and reusable schemas.
- `policy`: YAML policy schema, loading, validation, wildcard matching, constraint checks, and decision objects.
- `audit`: SQLite storage for firewall decisions.
- `mcp_firewall`: normalized tool calls, redaction, risk scoring, approval primitives, and firewall service facade.
- `prompt_injection`: payload library, detectors, scanner, and document mutator.
- `agent_eval`: trace schema validation, metrics, grading, and diffing.
- `rag_citation`: claim extraction, evidence heuristics, verification reports, and HTML rendering.
- `server`: FastAPI application and routes.
- `cli`: Typer command tree that exposes all products through `agentsec`.

The implementation is intentionally local-first. It does not call an external LLM API, does not require a hosted service, and does not assume a specific agent framework.

## Module Boundaries

The policy engine is shared infrastructure. The MCP Firewall uses it directly to decide tool calls. Other products use shared `Action`, `Risk`, `Violation`, and decision-style schemas where useful, but their core logic remains deterministic and product-specific.

The audit store only records firewall decisions. Prompt injection scan reports, trace grade results, and RAG citation reports are returned to the CLI/API caller and can be redirected or stored by the user.

## Firewall Data Flow

1. A tool-call JSON payload is parsed into `ToolCall`.
2. A YAML policy is loaded and validated into `Policy`.
3. `PolicyEngine` matches the tool name by exact match first, then wildcard match.
4. Constraints are evaluated:
   - `allowed_paths`
   - `readonly`
   - `max_rows`
   - `blocked_keywords`
5. Risk rules are applied with wildcard matching.
6. Tool input is recursively redacted with configured regex patterns.
7. A `FirewallDecision` is returned.
8. If an `AuditStore` is configured, the decision is inserted into SQLite and the `audit_id` is attached to the response.

## Policy Engine

The engine uses security-first defaults. If no tool policy matches, the configured default action applies, and the example policy defaults to `block`.

Tool matching supports exact names such as `filesystem.read` and wildcard patterns such as `shell.*`. If multiple wildcards match, the longest pattern wins.

Constraint violations force a `block` decision even when the matched tool action is `allow` or `require_approval`.

## Audit Logging

SQLite is used for local auditability without a service dependency. The `firewall_audit` table stores:

- session, user, agent, and tool identifiers
- decision, risk, reason
- original tool input
- redacted tool input
- context
- violations
- metadata

The CLI can show recent audit rows or export JSONL:

```bash
agentsec firewall audit --export-jsonl /tmp/audit.jsonl
```

## CLI Design

The CLI is the primary interface:

- `agentsec firewall check|audit|serve`
- `agentsec inject scan|mutate|payloads`
- `agentsec trace validate|grade|diff`
- `agentsec rag verify|report`
- `agentsec version`

Commands use Rich for readable terminal output and `--json` for automation when it is useful.

## API Design

The FastAPI server currently exposes one endpoint:

```text
POST /firewall/check
```

The request body is a `ToolCall`. The response is a `FirewallDecision`. The server uses the same policy engine and audit store as the CLI.
