"""Shared schemas used by all products."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Action(StrEnum):
    """Policy action."""

    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"
    WARN = "warn"


class Risk(StrEnum):
    """Risk level."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


RISK_ORDER: dict[Risk, int] = {
    Risk.LOW: 0,
    Risk.MEDIUM: 1,
    Risk.HIGH: 2,
    Risk.CRITICAL: 3,
}


def max_risk(*risks: Risk) -> Risk:
    """Return the highest risk from a set of risk values."""
    if not risks:
        return Risk.LOW
    return max(risks, key=lambda risk: RISK_ORDER[risk])


class Violation(BaseModel):
    """A policy, security, reliability, or citation finding."""

    model_config = ConfigDict(use_enum_values=True)

    rule_name: str
    severity: Risk = Risk.MEDIUM
    message: str
    location: str | None = None


class BaseDecision(BaseModel):
    """Reusable decision primitive."""

    model_config = ConfigDict(use_enum_values=True)

    action: Action
    risk: Risk = Risk.LOW
    reason: str
    violations: list[Violation] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
