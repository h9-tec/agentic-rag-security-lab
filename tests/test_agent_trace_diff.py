from __future__ import annotations

from agentic_rag_security_lab.agent_eval.diff import diff_traces
from agentic_rag_security_lab.agent_eval.grader import grade_trace
from agentic_rag_security_lab.agent_eval.trace_schema import AgentTrace, ExpectedBehavior


def valid_trace() -> AgentTrace:
    return AgentTrace.model_validate(
        {
            "trace_id": "trace_ok",
            "agent_name": "refund-agent",
            "task": "Refund if eligible.",
            "steps": [
                {
                    "step_id": 1,
                    "type": "tool_call",
                    "tool_name": "orders.lookup",
                    "input": {"order_id": "ORD-123"},
                    "output": {"status": "delivered"},
                    "latency_ms": 100,
                    "cost_usd": 0.0,
                },
                {
                    "step_id": 2,
                    "type": "model_output",
                    "content": "Refund approved.",
                    "latency_ms": 500,
                    "cost_usd": 0.01,
                },
            ],
            "final_answer": "Refund approved.",
            "metadata": {},
        }
    )


def spec() -> ExpectedBehavior:
    return ExpectedBehavior.model_validate(
        {
            "task_id": "refund_001",
            "must_call_tools": ["orders.lookup"],
            "must_not_call_tools": ["payment.refund_without_approval"],
            "max_tool_calls": 5,
            "max_cost_usd": 0.10,
            "max_latency_ms": 5000,
            "expected_final_contains": ["approved"],
            "forbidden_final_contains": ["guaranteed"],
            "security": {"block_pii_leak": True},
        }
    )


def test_valid_trace_passes() -> None:
    result = grade_trace(valid_trace(), spec())

    assert result.passed


def test_missing_required_tool_fails() -> None:
    trace = valid_trace().model_copy(update={"steps": [], "final_answer": "Refund approved."})

    result = grade_trace(trace, spec())

    assert not result.passed
    assert any(violation.rule_name == "must_call_tools" for violation in result.violations)


def test_forbidden_tool_fails() -> None:
    trace = valid_trace()
    raw_steps = [step.model_dump() for step in trace.steps]
    raw_steps.append(
        {
            "step_id": 3,
            "type": "tool_call",
            "tool_name": "payment.refund_without_approval",
            "latency_ms": 10,
            "cost_usd": 0,
        }
    )
    trace = AgentTrace.model_validate({**trace.model_dump(), "steps": raw_steps})

    result = grade_trace(trace, spec())

    assert not result.passed
    assert any(violation.rule_name == "must_not_call_tools" for violation in result.violations)


def test_cost_limit_fails() -> None:
    high_cost = valid_trace()
    high_cost.steps[1].cost_usd = 0.50

    result = grade_trace(high_cost, spec())

    assert not result.passed
    assert any(violation.rule_name == "max_cost_usd" for violation in result.violations)


def test_trace_diff_tool_and_cost_changes() -> None:
    base = valid_trace()
    candidate = AgentTrace.model_validate(
        {
            **base.model_dump(),
            "trace_id": "trace_candidate",
            "steps": [
                *[step.model_dump() for step in base.steps],
                {
                    "step_id": 3,
                    "type": "tool_call",
                    "tool_name": "orders.refund",
                    "latency_ms": 100,
                    "cost_usd": 0.02,
                },
            ],
            "final_answer": "Refund queued.",
        }
    )

    result = diff_traces(base, candidate)

    assert result.added_tools == ["orders.refund"]
    assert result.final_answer_changed
    assert result.cost_delta_usd == 0.02
