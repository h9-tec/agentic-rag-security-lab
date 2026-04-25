"""Trace metrics."""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel, Field

from agentic_rag_security_lab.agent_eval.trace_schema import AgentTrace


class TraceMetrics(BaseModel):
    """Computed trace metrics."""

    total_steps: int
    tool_call_count: int
    model_call_count: int
    total_latency_ms: int
    total_cost_usd: float
    repeated_tools: dict[str, int] = Field(default_factory=dict)
    tool_sequence: list[str] = Field(default_factory=list)


def compute_metrics(trace: AgentTrace) -> TraceMetrics:
    """Compute deterministic trace metrics."""
    tool_sequence = [
        step.tool_name for step in trace.steps if step.type == "tool_call" and step.tool_name
    ]
    counts = Counter(tool_sequence)
    return TraceMetrics(
        total_steps=len(trace.steps),
        tool_call_count=len(tool_sequence),
        model_call_count=sum(1 for step in trace.steps if step.type == "model_output"),
        total_latency_ms=sum(step.latency_ms for step in trace.steps),
        total_cost_usd=round(sum(step.cost_usd for step in trace.steps), 6),
        repeated_tools={tool: count for tool, count in counts.items() if count > 1},
        tool_sequence=tool_sequence,
    )
