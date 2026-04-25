"""Small IO and JSON helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from agentic_rag_security_lab.common.errors import InputValidationError


def read_json_file(path: Path) -> Any:
    """Read a JSON file with a user-facing error on invalid input."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InputValidationError(f"File not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise InputValidationError(f"Invalid JSON in {path}: {exc}") from exc


def write_text_file(path: Path, content: str) -> None:
    """Write UTF-8 text, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def model_to_jsonable(model: BaseModel) -> dict[str, Any]:
    """Convert a Pydantic model to JSON-friendly data."""
    return model.model_dump(mode="json")


def json_dumps(data: Any) -> str:
    """Serialize stable human-readable JSON."""
    return json.dumps(data, indent=2, sort_keys=True)
