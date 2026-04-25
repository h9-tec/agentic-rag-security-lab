"""Decision schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentic_rag_security_lab.common.schemas import Action, Risk, Violation


class FirewallDecision(BaseModel):
    """Structured decision returned by the MCP firewall."""

    model_config = ConfigDict(use_enum_values=True)

    decision: Action
    risk: Risk
    reason: str
    redacted_input: dict[str, Any] = Field(default_factory=dict)
    violations: list[Violation] = Field(default_factory=list)
    audit_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
