"""Secret redaction for tool inputs and audit logs."""

from __future__ import annotations

import copy
import re
from typing import Any

from agentic_rag_security_lab.policy.schemas import RedactionConfig


class Redactor:
    """Regex-based recursive redactor."""

    def __init__(self, config: RedactionConfig) -> None:
        self.config = config
        self._patterns = [
            (pattern.name, re.compile(pattern.regex)) for pattern in self.config.patterns
        ]

    def redact(self, value: Any) -> Any:
        """Return a redacted deep copy of any JSON-like input."""
        if not self.config.enabled:
            return copy.deepcopy(value)
        return self._redact_value(value)

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: self._redact_value(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        if isinstance(value, str):
            redacted = value
            for name, pattern in self._patterns:
                redacted = pattern.sub(f"[REDACTED:{name}]", redacted)
            return redacted
        return copy.deepcopy(value)
