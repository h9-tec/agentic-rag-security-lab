"""Approval request primitives."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall


class ApprovalRequest(BaseModel):
    """A concrete approval request for a blocked-by-default workflow."""

    approval_id: str
    tool_call: ToolCall
    reason: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    approved_by: str | None = None
    approved_at: datetime | None = None

    @property
    def is_approved(self) -> bool:
        return self.approved_by is not None and self.approved_at is not None
