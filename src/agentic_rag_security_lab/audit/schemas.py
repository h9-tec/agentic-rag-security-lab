"""Audit schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentic_rag_security_lab.common.schemas import Action, Risk, Violation


class AuditRecord(BaseModel):
    """Stored firewall decision."""

    model_config = ConfigDict(use_enum_values=True)

    audit_id: str
    created_at: datetime
    session_id: str
    user_id: str | None = None
    agent_name: str
    tool_name: str
    decision: Action
    risk: Risk
    reason: str
    tool_input: dict[str, Any] = Field(default_factory=dict)
    redacted_input: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    violations: list[Violation] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
