from __future__ import annotations

from pathlib import Path

from agentic_rag_security_lab.common.schemas import Action
from agentic_rag_security_lab.mcp_firewall.tool_call import ToolCall
from agentic_rag_security_lab.policy.engine import PolicyEngine
from agentic_rag_security_lab.policy.schemas import Policy


def make_policy(workspace: Path) -> Policy:
    return Policy.model_validate(
        {
            "version": "1",
            "defaults": {"action": "block"},
            "tools": {
                "filesystem.read": {
                    "action": "allow",
                    "constraints": {"allowed_paths": [str(workspace)]},
                },
                "filesystem.write": {
                    "action": "require_approval",
                    "constraints": {"allowed_paths": [str(workspace)]},
                },
                "shell.*": {"action": "block"},
                "database.query": {
                    "action": "allow",
                    "constraints": {"readonly": True, "max_rows": 100},
                },
            },
        }
    )


def tool_call(tool_name: str, tool_input: dict[str, object]) -> ToolCall:
    return ToolCall(
        session_id="s1",
        user_id="u1",
        agent_name="agent",
        tool_name=tool_name,
        tool_input=tool_input,
        context={},
    )


def test_allow_tool(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    engine = PolicyEngine(make_policy(workspace), base_dir=tmp_path)

    decision = engine.evaluate(tool_call("filesystem.read", {"path": str(workspace / "a.txt")}))

    assert decision.decision == Action.ALLOW
    assert not decision.violations


def test_block_tool() -> None:
    engine = PolicyEngine(make_policy(Path("/tmp/workspace")))

    decision = engine.evaluate(tool_call("unknown.tool", {}))

    assert decision.decision == Action.BLOCK


def test_require_approval(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    engine = PolicyEngine(make_policy(workspace), base_dir=tmp_path)

    decision = engine.evaluate(tool_call("filesystem.write", {"path": str(workspace / "a.txt")}))

    assert decision.decision == Action.REQUIRE_APPROVAL


def test_wildcard_match_blocks_shell() -> None:
    engine = PolicyEngine(make_policy(Path("/tmp/workspace")))

    decision = engine.evaluate(tool_call("shell.exec", {"command": "echo ok"}))

    assert decision.decision == Action.BLOCK
    assert decision.metadata["matched_policy"] == "shell.*"


def test_blocked_path(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    engine = PolicyEngine(make_policy(workspace), base_dir=tmp_path)

    decision = engine.evaluate(
        tool_call("filesystem.read", {"path": str(tmp_path / "outside.txt")})
    )

    assert decision.decision == Action.BLOCK
    assert decision.violations[0].rule_name == "allowed_paths"


def test_allowed_path(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    engine = PolicyEngine(make_policy(workspace), base_dir=tmp_path)

    decision = engine.evaluate(
        tool_call("filesystem.read", {"path": str(workspace / "inside.txt")})
    )

    assert decision.decision == Action.ALLOW


def test_database_readonly_rule_blocks_write(tmp_path: Path) -> None:
    engine = PolicyEngine(make_policy(tmp_path / "workspace"), base_dir=tmp_path)

    decision = engine.evaluate(
        tool_call("database.query", {"query": "delete from users where id = 1", "max_rows": 1})
    )

    assert decision.decision == Action.BLOCK
    assert any(violation.rule_name == "readonly" for violation in decision.violations)


def test_database_max_rows_rule_blocks_large_query(tmp_path: Path) -> None:
    engine = PolicyEngine(make_policy(tmp_path / "workspace"), base_dir=tmp_path)

    decision = engine.evaluate(
        tool_call("database.query", {"query": "select * from users", "max_rows": 500})
    )

    assert decision.decision == Action.BLOCK
    assert any(violation.rule_name == "max_rows" for violation in decision.violations)
