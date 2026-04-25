"""Firewall service facade."""

from __future__ import annotations

from pathlib import Path

from agentic_rag_security_lab.audit.store import AuditStore
from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall
from agentic_rag_security_lab.policy.decisions import FirewallDecision
from agentic_rag_security_lab.policy.engine import PolicyEngine
from agentic_rag_security_lab.policy.schemas import Policy


class Firewall:
    """Evaluate tool calls and persist decisions."""

    def __init__(
        self,
        policy: Policy,
        audit_store: AuditStore | None = None,
        policy_base_dir: Path | None = None,
    ) -> None:
        self.engine = PolicyEngine(policy, base_dir=policy_base_dir)
        self.audit_store = audit_store

    def check(self, tool_call: ToolCall) -> FirewallDecision:
        decision = self.engine.evaluate(tool_call)
        if self.audit_store is not None:
            audit_id = self.audit_store.record_decision(tool_call, decision)
            decision.audit_id = audit_id
        return decision
