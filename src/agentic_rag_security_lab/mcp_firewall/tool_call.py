"""Tool call schema."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    """A normalized tool call submitted by an agent runtime."""

    session_id: str
    user_id: str | None = None
    agent_name: str
    tool_name: str
    tool_input: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
