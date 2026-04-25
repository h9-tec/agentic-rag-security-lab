# Roadmap

## v0.1

- CLI
- Local firewall check
- Prompt injection scanner
- Trace grader
- Citation verifier

## v0.2

- MCP stdio proxy
- Approval queue
- OpenTelemetry traces
- HTML dashboards

## v0.3

- Docker sandbox
- OPA integration
- LangGraph integration
- LlamaIndex integration
- LangChain integration

## v0.4

- Enterprise ACL checks
- SIEM export
- Signed tool manifests
- Hosted dashboard

## Design Constraints

Future versions should preserve local deterministic behavior where possible. External model calls, hosted services, and heavy dependencies should be optional integrations, not requirements for the core CLI.
