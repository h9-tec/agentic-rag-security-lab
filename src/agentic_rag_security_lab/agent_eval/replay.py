"""Trace loading and validation helpers."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from agentic_rag_security_lab.agent_eval.trace_schema import AgentTrace, ExpectedBehavior
from agentic_rag_security_lab.common.errors import InputValidationError
from agentic_rag_security_lab.common.utils import read_json_file


def load_trace(path: Path) -> AgentTrace:
    """Load and validate an agent trace JSON file."""
    try:
        return AgentTrace.model_validate(read_json_file(path))
    except ValidationError as exc:
        raise InputValidationError(f"Invalid trace {path}: {exc}") from exc


def load_expected_behavior(path: Path) -> ExpectedBehavior:
    """Load and validate a YAML expected behavior spec."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InputValidationError(f"Spec file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise InputValidationError(f"Invalid YAML in spec {path}: {exc}") from exc
    try:
        return ExpectedBehavior.model_validate(raw)
    except ValidationError as exc:
        raise InputValidationError(f"Invalid expected behavior spec {path}: {exc}") from exc
