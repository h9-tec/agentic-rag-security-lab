"""Policy loading."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from agentic_rag_security_lab.common.errors import PolicyValidationError
from agentic_rag_security_lab.policy.schemas import Policy


def load_policy(path: Path) -> Policy:
    """Load and validate a YAML policy file."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyValidationError(f"Policy file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"Invalid YAML in policy {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise PolicyValidationError(f"Policy must be a YAML object: {path}")

    try:
        return Policy.model_validate(raw)
    except ValidationError as exc:
        raise PolicyValidationError(f"Invalid policy {path}: {exc}") from exc
