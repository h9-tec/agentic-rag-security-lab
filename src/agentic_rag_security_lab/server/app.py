"""FastAPI application factory."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI

from agentic_rag_security_lab.audit.store import AuditStore
from agentic_rag_security_lab.mcp_firewall.proxy import Firewall
from agentic_rag_security_lab.policy.loader import load_policy
from agentic_rag_security_lab.server.routes import router


def create_app(policy_path: Path, audit_db_path: Path | None = None) -> FastAPI:
    """Create a FastAPI app exposing the firewall check endpoint."""
    policy = load_policy(policy_path)
    audit_store = AuditStore(audit_db_path) if audit_db_path is not None else AuditStore()
    app = FastAPI(title="Agentic RAG Security Lab", version="0.1.0")
    app.state.firewall = Firewall(
        policy=policy,
        audit_store=audit_store,
        policy_base_dir=policy_path.parent,
    )
    app.include_router(router)
    return app
