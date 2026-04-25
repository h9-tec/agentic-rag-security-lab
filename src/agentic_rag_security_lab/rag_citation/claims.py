"""Claim extraction."""

from __future__ import annotations

import re

from pydantic import BaseModel


class Claim(BaseModel):
    """An atomic answer claim."""

    text: str


SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")


def split_claims(answer: str) -> list[Claim]:
    """Split an answer into sentence-level claims."""
    claims = []
    for part in SENTENCE_RE.split(answer.strip()):
        cleaned = part.strip()
        if cleaned:
            claims.append(Claim(text=cleaned))
    return claims
