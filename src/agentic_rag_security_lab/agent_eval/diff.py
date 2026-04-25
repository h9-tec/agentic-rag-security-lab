"""Trace diffing."""

from __future__ import annotations

from pydantic import BaseModel

from agentic_rag_security_lab.agent_eval.metrics import compute_metrics
from agentic_rag_security_lab.agent_eval.trace_schema import AgentTrace


class TraceDiff(BaseModel):
    """High-signal comparison between two traces."""

    base_trace_id: str
    candidate_trace_id: str
    base_tools: list[str]
    candidate_tools: list[str]
    added_tools: list[str]
    removed_tools: list[str]
    latency_delta_ms: int
    cost_delta_usd: float
    final_answer_changed: bool
    base_final_answer: str
    candidate_final_answer: str


def diff_traces(base: AgentTrace, candidate: AgentTrace) -> TraceDiff:
    """Compare two traces."""
    base_metrics = compute_metrics(base)
    candidate_metrics = compute_metrics(candidate)
    base_tools = base_metrics.tool_sequence
    candidate_tools = candidate_metrics.tool_sequence
    return TraceDiff(
        base_trace_id=base.trace_id,
        candidate_trace_id=candidate.trace_id,
        base_tools=base_tools,
        candidate_tools=candidate_tools,
        added_tools=[tool for tool in candidate_tools if tool not in base_tools],
        removed_tools=[tool for tool in base_tools if tool not in candidate_tools],
        latency_delta_ms=candidate_metrics.total_latency_ms - base_metrics.total_latency_ms,
        cost_delta_usd=round(candidate_metrics.total_cost_usd - base_metrics.total_cost_usd, 6),
        final_answer_changed=base.final_answer != candidate.final_answer,
        base_final_answer=base.final_answer,
        candidate_final_answer=candidate.final_answer,
    )
