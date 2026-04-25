"""Deterministic evidence matching helpers."""

from __future__ import annotations

import re

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "after",
    "be",
    "by",
    "for",
    "from",
    "has",
    "have",
    "in",
    "is",
    "of",
    "on",
    "or",
    "the",
    "to",
    "who",
    "with",
}

TOKEN_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]*")
NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
NEGATION_RE = re.compile(r"\b(no|not|never|without|cannot|can't|isn't|aren't)\b", re.IGNORECASE)


def tokens(text: str) -> set[str]:
    """Return normalized content tokens."""
    return {token.lower() for token in TOKEN_RE.findall(text) if token.lower() not in STOPWORDS}


def numbers(text: str) -> set[str]:
    """Return normalized numeric strings."""
    return set(NUMBER_RE.findall(text))


def has_negation(text: str) -> bool:
    """Detect simple lexical negation."""
    return bool(NEGATION_RE.search(text))


def lexical_overlap(left: str, right: str) -> float:
    """Jaccard-like overlap from left tokens into right tokens."""
    left_tokens = tokens(left)
    right_tokens = tokens(right)
    if not left_tokens:
        return 0.0
    return len(left_tokens & right_tokens) / len(left_tokens)


def same_topic(left: str, right: str) -> bool:
    """Return true when two snippets appear to discuss the same topic."""
    return lexical_overlap(left, right) >= 0.45 or lexical_overlap(right, left) >= 0.45


def source_year(source_id: str, title: str, explicit_year: int | None = None) -> int | None:
    """Extract a source year from metadata, id, or title."""
    if explicit_year is not None:
        return explicit_year
    match = re.search(r"\b(20\d{2}|19\d{2})\b", f"{source_id} {title}")
    return int(match.group(1)) if match else None
