"""Risk scoring helpers for tool calls."""

from __future__ import annotations

from fnmatch import fnmatchcase

from agentic_rag_security_lab.common.schemas import Risk, max_risk
from agentic_rag_security_lab.policy.schemas import Policy


def score_tool_risk(tool_name: str, policy: Policy) -> tuple[Risk, list[str]]:
    """Score a tool call from policy risk rules."""
    matched: list[Risk] = []
    rule_names: list[str] = []
    for rule in policy.risk_rules:
        if fnmatchcase(tool_name, rule.when_tool_matches):
            matched.append(Risk(rule.risk))
            rule_names.append(rule.name)
    return max_risk(*matched) if matched else Risk.LOW, rule_names
