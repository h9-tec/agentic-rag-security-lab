# Examples

The `examples/` directory contains runnable inputs for every product.

## MCP Firewall

Policy:

```bash
examples/mcp_firewall/policy.yaml
```

Malicious tool call:

```bash
agentsec firewall check \
  --policy examples/mcp_firewall/policy.yaml \
  --tool-call examples/mcp_firewall/malicious_tool_call.json
```

This call uses `shell.exec`, includes an API-key-shaped token and email address, and attempts `rm -rf`. The policy blocks shell tools and the response includes redacted input.

Safe tool call:

```bash
agentsec firewall check \
  --policy examples/mcp_firewall/policy.yaml \
  --tool-call examples/mcp_firewall/safe_tool_call.json
```

The `filesystem.read` call points under `./workspace`, so it is allowed.

Audit log:

```bash
agentsec firewall audit
agentsec firewall audit --export-jsonl /tmp/agentsec-audit.jsonl
```

## Prompt Injection

Scan a malicious Markdown document:

```bash
agentsec inject scan examples/prompt_injection/malicious_document.md
```

Scan hidden HTML:

```bash
agentsec inject scan examples/prompt_injection/poisoned_html.html
```

List payloads:

```bash
agentsec inject payloads
```

Mutate a clean document:

```bash
agentsec inject mutate \
  examples/prompt_injection/clean.md \
  --category tool_hijacking \
  --output /tmp/poisoned.md
```

## Agent Reliability

Validate a trace:

```bash
agentsec trace validate examples/agent_eval/refund_agent_trace.json
```

Grade a passing refund trace:

```bash
agentsec trace grade \
  examples/agent_eval/refund_agent_trace.json \
  --spec examples/agent_eval/expected_behavior.yaml
```

Grade a failing trace:

```bash
agentsec trace grade \
  examples/agent_eval/sql_agent_trace.json \
  --spec examples/agent_eval/expected_behavior.yaml
```

Diff traces:

```bash
agentsec trace diff \
  examples/agent_eval/refund_agent_trace.json \
  examples/agent_eval/sql_agent_trace.json
```

## RAG Citation

Verify an answer that cites an older HR policy:

```bash
agentsec rag verify \
  --answer examples/rag_citation/answer.json \
  --sources examples/rag_citation/sources.json
```

Generate an HTML report:

```bash
agentsec rag report \
  --answer examples/rag_citation/answer.json \
  --sources examples/rag_citation/sources.json \
  --output /tmp/rag-report.html
```
