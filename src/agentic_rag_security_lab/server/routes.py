"""FastAPI routes."""

from __future__ import annotations

from fastapi import APIRouter, Request

from agentic_rag_security_lab.mcp_firewall.proxy import Firewall
from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall
from agentic_rag_security_lab.policy.decisions import FirewallDecision

router = APIRouter()


@router.post("/firewall/check", response_model=FirewallDecision)
def firewall_check(request: Request, tool_call: ToolCall) -> FirewallDecision:
    """Evaluate a firewall tool call."""
    firewall = request.app.state.firewall
    if not isinstance(firewall, Firewall):
        raise RuntimeError("Firewall service is not configured on the FastAPI app.")
    return firewall.check(tool_call)
