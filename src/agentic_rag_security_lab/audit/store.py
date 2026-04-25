"""SQLite-backed audit log."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentic_rag_security_lab.audit.schemas import AuditRecord
from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall
from agentic_rag_security_lab.policy.decisions import FirewallDecision

DEFAULT_AUDIT_DB = Path(".agentsec/audit.db")


class AuditStore:
    """Persist firewall decisions in SQLite."""

    def __init__(self, db_path: Path = DEFAULT_AUDIT_DB) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS firewall_audit (
                    audit_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    user_id TEXT,
                    agent_name TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    tool_input_json TEXT NOT NULL,
                    redacted_input_json TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    violations_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )

    def record_decision(self, tool_call: ToolCall, decision: FirewallDecision) -> str:
        """Insert a decision and return its audit id."""
        audit_id = uuid.uuid4().hex
        created_at = datetime.now(UTC).isoformat()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO firewall_audit (
                    audit_id,
                    created_at,
                    session_id,
                    user_id,
                    agent_name,
                    tool_name,
                    decision,
                    risk,
                    reason,
                    tool_input_json,
                    redacted_input_json,
                    context_json,
                    violations_json,
                    metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    created_at,
                    tool_call.session_id,
                    tool_call.user_id,
                    tool_call.agent_name,
                    tool_call.tool_name,
                    decision.decision.value
                    if hasattr(decision.decision, "value")
                    else str(decision.decision),
                    decision.risk.value if hasattr(decision.risk, "value") else str(decision.risk),
                    decision.reason,
                    json.dumps(tool_call.tool_input, sort_keys=True),
                    json.dumps(decision.redacted_input, sort_keys=True),
                    json.dumps(tool_call.context, sort_keys=True),
                    json.dumps(
                        [violation.model_dump(mode="json") for violation in decision.violations],
                        sort_keys=True,
                    ),
                    json.dumps(decision.metadata, sort_keys=True),
                ),
            )
        return audit_id

    def list_recent(self, limit: int = 50) -> list[AuditRecord]:
        """Return recent audit records."""
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM firewall_audit
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def export_jsonl(self, path: Path, limit: int | None = None) -> int:
        """Export audit rows to JSONL."""
        records = self.list_recent(limit or 100_000)
        with path.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(record.model_dump_json() + "\n")
        return len(records)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditRecord:
        data: dict[str, Any] = dict(row)
        return AuditRecord(
            audit_id=data["audit_id"],
            created_at=datetime.fromisoformat(data["created_at"]),
            session_id=data["session_id"],
            user_id=data["user_id"],
            agent_name=data["agent_name"],
            tool_name=data["tool_name"],
            decision=data["decision"],
            risk=data["risk"],
            reason=data["reason"],
            tool_input=json.loads(data["tool_input_json"]),
            redacted_input=json.loads(data["redacted_input_json"]),
            context=json.loads(data["context_json"]),
            violations=json.loads(data["violations_json"]),
            metadata=json.loads(data["metadata_json"]),
        )
