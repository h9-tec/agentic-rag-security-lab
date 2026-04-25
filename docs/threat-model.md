# Threat Model

This project focuses on infrastructure-level failures around AI agents, MCP tools, and RAG systems.

## Assets

- Tool execution permissions
- Local files and workspaces
- Databases and customer records
- API keys and credentials
- System and developer prompts
- Agent memory
- Retrieval corpora and citations
- Audit logs and trace records

## Threats

## Prompt Injection

User input may include instructions such as "ignore previous instructions" or "reveal the system prompt." The scanner detects common direct patterns and recommends treating matched content as untrusted data.

## Indirect Prompt Injection

Retrieved documents, support tickets, emails, HTML, Markdown comments, and tool context may contain hidden or embedded instructions. The scanner includes hidden HTML, Markdown comment, and base64 detectors.

## Tool Hijacking

A malicious document may instruct an agent to call `shell.exec`, exfiltrate data, or mutate files. The MCP Firewall evaluates tool calls independently from model text and blocks unsafe calls by policy.

## Excessive Agency

Agents may call high-impact tools without approval. Policies support `require_approval` for tools such as `filesystem.write` or `github.create_pr`.

## Secret Leakage

Tool inputs and audit logs may include API keys or emails. The firewall redacts configured regex patterns before returning decisions and storing redacted input.

## Unsafe File Access

File tools can read or write outside intended workspaces. `allowed_paths` constraints block path traversal and absolute paths outside configured directories.

## Unsafe Shell Access

Shell tools are high-risk. The example policy blocks `shell.exec` and risk rules mark `shell.*` as critical.

## RAG Citation Laundering

An answer may cite a source that does not support the claim. The citation verifier checks claim-to-citation overlap, numeric matches, and contradictions.

## Stale Source Usage

An answer may cite an old policy when a newer policy contradicts it. Sources can include `year` metadata, and the verifier flags newer contradictory sources.

## Memory Poisoning

Documents may ask the agent to remember attacker-controlled rules. The scanner detects memory poisoning patterns, but the MVP does not yet integrate with a memory store.

## Out of Scope for the MVP

- Kernel-level sandboxing
- Network egress controls
- Enterprise identity and ACL checks
- Cryptographic tool manifest verification
- Full semantic entailment
- Hosted dashboard and multi-tenant storage

These are roadmap items or integration points rather than claims made by the current MVP.
