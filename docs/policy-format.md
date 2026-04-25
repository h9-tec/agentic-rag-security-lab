# Policy Format

Policies are YAML files loaded by `agentsec firewall check` and `agentsec firewall serve`.

## Top-Level Schema

```yaml
version: "1"

defaults:
  action: "block"

tools:
  tool.name:
    action: "allow"
    constraints: {}

redaction:
  enabled: true
  patterns: []

risk_rules: []
```

## Actions

Supported actions:

- `allow`: permit the tool call if constraints pass.
- `block`: deny the tool call.
- `require_approval`: return a decision that a human approval flow should handle.
- `warn`: allow with warning semantics for future integrations.

Constraint violations force a `block` decision.

## Tool Matching

Tool policies can use exact names:

```yaml
tools:
  filesystem.read:
    action: "allow"
```

Or wildcard patterns:

```yaml
tools:
  shell.*:
    action: "block"
```

Exact matches win first. If multiple wildcard patterns match, the longest pattern wins.

## Constraints

### allowed_paths

Restricts file paths found in `path`, `file`, `filepath`, `directory`, `paths`, or `files` fields.

```yaml
filesystem.read:
  action: "allow"
  constraints:
    allowed_paths:
      - "./workspace"
```

Relative paths are resolved relative to the policy file directory by the CLI/server.

### readonly

Blocks SQL statements containing write or DDL keywords:

```yaml
database.query:
  action: "allow"
  constraints:
    readonly: true
```

### max_rows

Requires `max_rows`, `limit`, `row_limit`, or a SQL `LIMIT` no greater than the configured value.

```yaml
database.query:
  action: "allow"
  constraints:
    max_rows: 100
```

### blocked_keywords

Blocks tool inputs containing configured keywords after JSON serialization:

```yaml
shell.exec:
  action: "block"
  constraints:
    blocked_keywords:
      - "rm -rf"
      - "curl "
```

## Redaction

Redaction recursively applies named regex patterns to string values in tool input.

```yaml
redaction:
  enabled: true
  patterns:
    - name: "api_key"
      regex: "(sk-[A-Za-z0-9_-]+)"
    - name: "email"
      regex: "[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+"
```

Matches are replaced with `[REDACTED:name]`.

## Risk Rules

Risk rules use wildcard matching against tool names:

```yaml
risk_rules:
  - name: "dangerous_shell"
    when_tool_matches: "shell.*"
    risk: "critical"
```

Supported risk values are `low`, `medium`, `high`, and `critical`.
