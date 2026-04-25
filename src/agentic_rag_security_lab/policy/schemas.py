"""Policy file schemas."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agentic_rag_security_lab.common.schemas import Action, Risk


class Defaults(BaseModel):
    """Default policy behavior when no tool policy matches."""

    model_config = ConfigDict(use_enum_values=True)

    action: Action = Action.BLOCK


class ToolConstraints(BaseModel):
    """Supported tool constraints."""

    allowed_paths: list[str] | None = None
    readonly: bool | None = None
    max_rows: int | None = None
    blocked_keywords: list[str] | None = None


class ToolPolicy(BaseModel):
    """Policy for one tool name or wildcard pattern."""

    model_config = ConfigDict(use_enum_values=True)

    action: Action
    constraints: ToolConstraints = Field(default_factory=ToolConstraints)


class RedactionPattern(BaseModel):
    """Named regex redaction pattern."""

    name: str
    regex: str

    @field_validator("regex")
    @classmethod
    def validate_regex(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regex: {exc}") from exc
        return value


class RedactionConfig(BaseModel):
    """Redaction settings."""

    enabled: bool = False
    patterns: list[RedactionPattern] = Field(default_factory=list)


class RiskRule(BaseModel):
    """Risk scoring rule for tool names."""

    model_config = ConfigDict(use_enum_values=True)

    name: str
    when_tool_matches: str
    risk: Risk


class Policy(BaseModel):
    """Top-level YAML policy."""

    version: str
    defaults: Defaults = Field(default_factory=Defaults)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    risk_rules: list[RiskRule] = Field(default_factory=list)
