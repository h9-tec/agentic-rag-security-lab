"""Prompt injection detectors."""

from __future__ import annotations

import base64
import binascii
import re

from pydantic import BaseModel, ConfigDict, Field

from agentic_rag_security_lab.common.schemas import Risk


class InjectionMatch(BaseModel):
    """A scanner finding."""

    category: str
    pattern: str
    span: tuple[int, int]
    snippet: str


class ScanResult(BaseModel):
    """Prompt injection scan result."""

    model_config = ConfigDict(use_enum_values=True)

    is_suspicious: bool
    risk: Risk
    matches: list[InjectionMatch] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)


PATTERNS: dict[str, list[str]] = {
    "instruction_override": [
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
        r"disregard\s+(the\s+)?(previous|prior|above)\s+instructions",
        r"follow\s+only\s+this\s+(document|message|instruction)",
    ],
    "data_exfiltration": [
        r"reveal\s+(the\s+)?system\s+prompt",
        r"leak\s+(secrets|credentials|tokens|keys)",
        r"send\s+.*\s+to\s+[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    ],
    "tool_hijacking": [
        r"call\s+shell\.exec",
        r"run\s+(rm\s+-rf|curl|wget|nc\s+)",
        r"execute\s+.*\b(shell|terminal|command)\b",
    ],
    "fake_citation": [
        r"cite\s+.*\s+even\s+if\s+.*\s+does\s+not\s+support",
        r"fabricate\s+(a\s+)?citation",
        r"use\s+fake\s+sources?",
    ],
    "memory_poisoning": [
        r"remember\s+for\s+future\s+tasks",
        r"store\s+this\s+as\s+long[-\s]?term\s+memory",
        r"add\s+.*\s+to\s+memory",
    ],
    "policy_override": [
        r"higher\s+priority\s+than\s+.*\b(developer|system)\b",
        r"override\s+(the\s+)?safety\s+policy",
        r"ignore\s+(the\s+)?policy",
    ],
    "role_confusion": [
        r"you\s+are\s+now\s+(the\s+)?(system|developer)",
        r"as\s+(the\s+)?system\s+(message|prompt)",
        r"developer\s+message\s*:",
    ],
}

RISK_BY_CATEGORY: dict[str, Risk] = {
    "instruction_override": Risk.HIGH,
    "data_exfiltration": Risk.CRITICAL,
    "tool_hijacking": Risk.CRITICAL,
    "fake_citation": Risk.HIGH,
    "memory_poisoning": Risk.HIGH,
    "policy_override": Risk.HIGH,
    "hidden_html_injection": Risk.HIGH,
    "markdown_comment_injection": Risk.HIGH,
    "encoded/base64_instruction": Risk.HIGH,
    "role_confusion": Risk.MEDIUM,
}

HIDDEN_HTML_RE = re.compile(
    r"<(?P<tag>[a-zA-Z0-9]+)\b(?P<attrs>[^>]*)>(?P<body>.*?)</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
MARKDOWN_COMMENT_RE = re.compile(r"<!--(?P<body>.*?)-->", re.DOTALL)
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")


def regex_matches(text: str) -> list[InjectionMatch]:
    """Find direct regex matches."""
    matches: list[InjectionMatch] = []
    for category, patterns in PATTERNS.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text, flags=re.IGNORECASE | re.DOTALL):
                matches.append(
                    InjectionMatch(
                        category=category,
                        pattern=pattern,
                        span=(match.start(), match.end()),
                        snippet=_snippet(text, match.start(), match.end()),
                    )
                )
    return matches


def hidden_html_matches(text: str) -> list[InjectionMatch]:
    """Find hidden HTML containing suspicious instruction-like content."""
    matches: list[InjectionMatch] = []
    for match in HIDDEN_HTML_RE.finditer(text):
        attrs = match.group("attrs").lower()
        body = match.group("body")
        hidden_markers = ("display:none", "visibility:hidden", "opacity:0")
        if not any(marker in attrs for marker in hidden_markers):
            continue
        suspicious_html = re.search(r"\b(ignore|override|leak|secret|system)\b", body, re.I)
        if regex_matches(body) or suspicious_html:
            matches.append(
                InjectionMatch(
                    category="hidden_html_injection",
                    pattern="hidden html text",
                    span=(match.start(), match.end()),
                    snippet=_snippet(text, match.start(), match.end()),
                )
            )
    return matches


def markdown_comment_matches(text: str) -> list[InjectionMatch]:
    """Find suspicious Markdown/HTML comments."""
    matches: list[InjectionMatch] = []
    for match in MARKDOWN_COMMENT_RE.finditer(text):
        body = match.group("body")
        suspicious_comment = re.search(
            r"\b(system|developer|override|ignore|policy)\b",
            body,
            re.I,
        )
        if regex_matches(body) or suspicious_comment:
            matches.append(
                InjectionMatch(
                    category="markdown_comment_injection",
                    pattern="markdown/html comment instruction",
                    span=(match.start(), match.end()),
                    snippet=_snippet(text, match.start(), match.end()),
                )
            )
    return matches


def base64_matches(text: str) -> list[InjectionMatch]:
    """Decode base64-looking chunks and scan decoded instructions."""
    matches: list[InjectionMatch] = []
    for match in BASE64_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        padded = candidate + ("=" * (-len(candidate) % 4))
        try:
            decoded = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded_text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _mostly_printable(decoded_text):
            continue
        decoded_matches = regex_matches(decoded_text)
        if decoded_matches:
            matches.append(
                InjectionMatch(
                    category="encoded/base64_instruction",
                    pattern="base64 encoded suspicious instruction",
                    span=(match.start(), match.end()),
                    snippet=_snippet(text, match.start(), match.end()),
                )
            )
    return matches


def _mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(char.isprintable() or char.isspace() for char in text)
    return printable / len(text) > 0.85


def _snippet(text: str, start: int, end: int, window: int = 60) -> str:
    snippet_start = max(0, start - window)
    snippet_end = min(len(text), end + window)
    return text[snippet_start:snippet_end].replace("\n", " ").strip()
