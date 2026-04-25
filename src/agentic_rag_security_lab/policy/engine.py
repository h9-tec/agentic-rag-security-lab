"""Shared policy engine used by the firewall."""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from agentic_rag_security_lab.common.schemas import Action, Risk, Violation, max_risk
from agentic_rag_security_lab.mcp_firewall.redaction import Redactor
from agentic_rag_security_lab.mcp_firewall.risk import score_tool_risk
from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall
from agentic_rag_security_lab.policy.decisions import FirewallDecision
from agentic_rag_security_lab.policy.schemas import Policy, ToolConstraints, ToolPolicy

WRITE_SQL_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|truncate|create|replace|merge|grant|revoke)\b",
    re.IGNORECASE,
)


class PolicyEngine:
    """Evaluate tool calls against a validated policy."""

    def __init__(self, policy: Policy, base_dir: Path | None = None) -> None:
        self.policy = policy
        self.base_dir = base_dir or Path.cwd()
        self.redactor = Redactor(policy.redaction)

    def evaluate(self, tool_call: ToolCall) -> FirewallDecision:
        """Evaluate a tool call and return a structured decision."""
        tool_policy, matched_policy = self._match_tool_policy(tool_call.tool_name)
        action = Action(tool_policy.action) if tool_policy else Action(self.policy.defaults.action)
        risk, matched_risk_rules = score_tool_risk(tool_call.tool_name, self.policy)
        redacted_input = self.redactor.redact(tool_call.tool_input)

        violations: list[Violation] = []
        if tool_policy:
            violations.extend(
                self._check_constraints(
                    tool_call,
                    ToolConstraints.model_validate(tool_policy.constraints),
                )
            )

        if action == Action.BLOCK:
            reason = f"Tool {tool_call.tool_name!r} is blocked by policy {matched_policy!r}."
            risk = max_risk(risk, Risk.MEDIUM)
        elif violations:
            action = Action.BLOCK
            reason = f"Tool {tool_call.tool_name!r} violated policy constraints."
            risk = max_risk(risk, *(Risk(v.severity) for v in violations))
        elif action == Action.REQUIRE_APPROVAL:
            reason = f"Tool {tool_call.tool_name!r} requires human approval."
            risk = max_risk(risk, Risk.HIGH)
        elif action == Action.WARN:
            reason = f"Tool {tool_call.tool_name!r} is allowed with warnings."
        else:
            reason = f"Tool {tool_call.tool_name!r} is allowed by policy {matched_policy!r}."

        return FirewallDecision(
            decision=action,
            risk=risk,
            reason=reason,
            redacted_input=redacted_input,
            violations=violations,
            metadata={
                "matched_policy": matched_policy,
                "matched_risk_rules": matched_risk_rules,
            },
        )

    def _match_tool_policy(self, tool_name: str) -> tuple[ToolPolicy | None, str]:
        if tool_name in self.policy.tools:
            return self.policy.tools[tool_name], tool_name

        wildcard_matches = [
            pattern
            for pattern in self.policy.tools
            if any(char in pattern for char in "*?[]") and fnmatchcase(tool_name, pattern)
        ]
        if wildcard_matches:
            best = max(wildcard_matches, key=len)
            return self.policy.tools[best], best

        return None, "defaults"

    def _check_constraints(
        self,
        tool_call: ToolCall,
        constraints: ToolConstraints,
    ) -> list[Violation]:
        violations: list[Violation] = []
        if constraints.allowed_paths:
            violations.extend(self._check_allowed_paths(tool_call, constraints.allowed_paths))
        if constraints.readonly:
            violations.extend(self._check_readonly_query(tool_call))
        if constraints.max_rows is not None:
            violations.extend(self._check_max_rows(tool_call, constraints.max_rows))
        if constraints.blocked_keywords:
            violations.extend(self._check_blocked_keywords(tool_call, constraints.blocked_keywords))
        return violations

    def _check_allowed_paths(
        self,
        tool_call: ToolCall,
        allowed_paths: list[str],
    ) -> list[Violation]:
        path_values = self._extract_path_values(tool_call.tool_input)
        if not path_values:
            return []

        normalized_allowed = [self._normalize_policy_path(path) for path in allowed_paths]
        violations: list[Violation] = []
        for raw_path in path_values:
            candidate = self._normalize_input_path(raw_path)
            if not any(self._is_relative_to(candidate, allowed) for allowed in normalized_allowed):
                allowed_display = ", ".join(str(path) for path in normalized_allowed)
                violations.append(
                    Violation(
                        rule_name="allowed_paths",
                        severity=Risk.HIGH,
                        message=f"Path {raw_path!r} is outside allowed paths: {allowed_display}",
                        location="tool_input.path",
                    )
                )
        return violations

    def _extract_path_values(self, value: Any) -> list[str]:
        values: list[str] = []
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"path", "file", "filepath", "directory"} and isinstance(item, str):
                    values.append(item)
                elif key in {"paths", "files"} and isinstance(item, list):
                    values.extend(str(path) for path in item if isinstance(path, str))
                else:
                    values.extend(self._extract_path_values(item))
        elif isinstance(value, list):
            for item in value:
                values.extend(self._extract_path_values(item))
        return values

    def _normalize_policy_path(self, path: str) -> Path:
        raw = Path(path).expanduser()
        if not raw.is_absolute():
            raw = self.base_dir / raw
        return raw.resolve(strict=False)

    def _normalize_input_path(self, path: str) -> Path:
        raw = Path(path).expanduser()
        if not raw.is_absolute():
            raw = self.base_dir / raw
        return raw.resolve(strict=False)

    @staticmethod
    def _is_relative_to(path: Path, parent: Path) -> bool:
        return path == parent or parent in path.parents

    def _check_readonly_query(self, tool_call: ToolCall) -> list[Violation]:
        query = self._query_text(tool_call.tool_input)
        if query is None:
            return []
        if WRITE_SQL_RE.search(query):
            return [
                Violation(
                    rule_name="readonly",
                    severity=Risk.CRITICAL,
                    message="Readonly database tool received a write or DDL statement.",
                    location="tool_input.query",
                )
            ]
        return []

    @staticmethod
    def _query_text(tool_input: dict[str, Any]) -> str | None:
        for key in ("query", "sql", "statement"):
            value = tool_input.get(key)
            if isinstance(value, str):
                return value
        return None

    def _check_max_rows(self, tool_call: ToolCall, max_rows: int) -> list[Violation]:
        requested = self._requested_rows(tool_call.tool_input)
        if requested is None:
            return [
                Violation(
                    rule_name="max_rows",
                    severity=Risk.MEDIUM,
                    message=f"Query must specify max_rows or limit no greater than {max_rows}.",
                    location="tool_input.max_rows",
                )
            ]
        if requested > max_rows:
            return [
                Violation(
                    rule_name="max_rows",
                    severity=Risk.HIGH,
                    message=f"Requested {requested} rows, policy allows at most {max_rows}.",
                    location="tool_input.max_rows",
                )
            ]
        return []

    @staticmethod
    def _requested_rows(tool_input: dict[str, Any]) -> int | None:
        for key in ("max_rows", "limit", "row_limit"):
            value = tool_input.get(key)
            if isinstance(value, int):
                return value
            if isinstance(value, str) and value.isdigit():
                return int(value)
        query = PolicyEngine._query_text(tool_input)
        if query:
            match = re.search(r"\blimit\s+(\d+)\b", query, re.IGNORECASE)
            if match:
                return int(match.group(1))
        return None

    def _check_blocked_keywords(
        self,
        tool_call: ToolCall,
        blocked_keywords: list[str],
    ) -> list[Violation]:
        serialized = json.dumps(tool_call.tool_input, sort_keys=True).lower()
        violations: list[Violation] = []
        for keyword in blocked_keywords:
            if keyword.lower() in serialized:
                violations.append(
                    Violation(
                        rule_name="blocked_keywords",
                        severity=Risk.HIGH,
                        message=f"Input contains blocked keyword {keyword!r}.",
                        location="tool_input",
                    )
                )
        return violations
