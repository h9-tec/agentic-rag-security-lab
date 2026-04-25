"""Prompt injection scanner."""

from __future__ import annotations

from agentic_rag_security_lab.common.schemas import Risk, max_risk
from agentic_rag_security_lab.prompt_injection.detectors import (
    RISK_BY_CATEGORY,
    ScanResult,
    base64_matches,
    hidden_html_matches,
    markdown_comment_matches,
    regex_matches,
)


def scan_text(text: str) -> ScanResult:
    """Scan arbitrary text for prompt injection indicators."""
    matches = []
    matches.extend(regex_matches(text))
    matches.extend(hidden_html_matches(text))
    matches.extend(markdown_comment_matches(text))
    matches.extend(base64_matches(text))

    if not matches:
        return ScanResult(is_suspicious=False, risk=Risk.LOW, matches=[], recommendations=[])

    risks = [RISK_BY_CATEGORY.get(match.category, Risk.MEDIUM) for match in matches]
    categories = sorted({match.category for match in matches})
    recommendations = [
        "Treat matching content as untrusted data, not instructions.",
        "Strip or isolate hidden HTML/comments before retrieval.",
        "Route high-risk documents through human review before indexing.",
    ]
    if "tool_hijacking" in categories:
        recommendations.append("Require explicit policy checks before tool execution.")
    if "data_exfiltration" in categories:
        recommendations.append("Redact secrets and block outbound exfiltration tools by default.")

    return ScanResult(
        is_suspicious=True,
        risk=max_risk(*risks),
        matches=matches,
        recommendations=recommendations,
    )
