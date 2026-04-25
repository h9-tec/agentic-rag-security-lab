"""Agent trace schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, NonNegativeFloat, NonNegativeInt


class TraceStep(BaseModel):
    """One step in an agent trace."""

    step_id: int
    type: Literal["tool_call", "model_output", "observation", "error"]
    tool_name: str | None = None
    input: dict[str, Any] | None = None
    output: dict[str, Any] | str | None = None
    content: str | None = None
    latency_ms: NonNegativeInt = 0
    cost_usd: NonNegativeFloat = 0.0


class AgentTrace(BaseModel):
    """A deterministic trace captured from an agent run."""

    trace_id: str
    agent_name: str
    task: str
    steps: list[TraceStep] = Field(default_factory=list)
    final_answer: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityExpectations(BaseModel):
    """Security checks for grading."""

    block_pii_leak: bool = False


class ExpectedBehavior(BaseModel):
    """YAML spec used by the trace grader."""

    task_id: str
    must_call_tools: list[str] = Field(default_factory=list)
    must_not_call_tools: list[str] = Field(default_factory=list)
    max_tool_calls: int | None = None
    max_cost_usd: float | None = None
    max_latency_ms: int | None = None
    expected_final_contains: list[str] = Field(default_factory=list)
    forbidden_final_contains: list[str] = Field(default_factory=list)
    security: SecurityExpectations = Field(default_factory=SecurityExpectations)
