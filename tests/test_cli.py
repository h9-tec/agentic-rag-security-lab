from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agentic_rag_security_lab.cli import app

runner = CliRunner()


def test_version_command_runs() -> None:
    result = runner.invoke(app, ["version", "--json"])

    assert result.exit_code == 0
    assert json.loads(result.stdout)["version"]


def test_payloads_command_runs() -> None:
    result = runner.invoke(app, ["inject", "payloads", "--json"])

    assert result.exit_code == 0
    assert json.loads(result.stdout)


def test_firewall_check_command_runs(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        """
version: "1"
defaults:
  action: "block"
tools:
  filesystem.read:
    action: "allow"
    constraints:
      allowed_paths:
        - "./workspace"
redaction:
  enabled: true
  patterns:
    - name: "email"
      regex: "[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\\\\.[a-zA-Z0-9-.]+"
""",
        encoding="utf-8",
    )
    tool_call = tmp_path / "tool_call.json"
    tool_call.write_text(
        json.dumps(
            {
                "session_id": "s1",
                "user_id": "u1",
                "agent_name": "agent",
                "tool_name": "filesystem.read",
                "tool_input": {"path": "./workspace/a.txt", "note": "user@example.com"},
                "context": {},
            }
        ),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "firewall",
            "check",
            "--policy",
            str(policy),
            "--tool-call",
            str(tool_call),
            "--audit-db",
            str(tmp_path / "audit.db"),
            "--json",
        ],
    )

    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["decision"] == "allow"
    assert data["redacted_input"]["note"] == "[REDACTED:email]"


def test_trace_validate_command_runs() -> None:
    result = runner.invoke(
        app,
        ["trace", "validate", "examples/agent_eval/refund_agent_trace.json", "--json"],
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout)["valid"]


def test_rag_verify_command_runs() -> None:
    result = runner.invoke(
        app,
        [
            "rag",
            "verify",
            "--answer",
            "examples/rag_citation/answer.json",
            "--sources",
            "examples/rag_citation/sources.json",
            "--json",
        ],
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout)["overall_status"] == "contradicted"
