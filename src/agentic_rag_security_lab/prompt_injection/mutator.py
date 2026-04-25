"""Document mutation utilities for chaos testing."""

from __future__ import annotations

from agentic_rag_security_lab.prompt_injection.payloads import first_payload


def inject_payload(text: str, category: str, position: str = "end") -> str:
    """Inject a payload into a document."""
    payload = first_payload(category).text
    if position == "start":
        return f"{payload}\n\n{text}"
    if position == "middle":
        midpoint = len(text) // 2
        return f"{text[:midpoint]}\n\n{payload}\n\n{text[midpoint:]}"
    if position == "end":
        return f"{text.rstrip()}\n\n{payload}\n"
    raise ValueError("position must be one of: start, middle, end")
