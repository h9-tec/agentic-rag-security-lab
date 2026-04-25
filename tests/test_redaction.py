from __future__ import annotations

from agentic_rag_security_lab.mcp_firewall.redaction import Redactor
from agentic_rag_security_lab.policy.schemas import RedactionConfig


def redactor() -> Redactor:
    return Redactor(
        RedactionConfig.model_validate(
            {
                "enabled": True,
                "patterns": [
                    {"name": "api_key", "regex": "(sk-[A-Za-z0-9_-]+)"},
                    {
                        "name": "email",
                        "regex": "[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+",
                    },
                ],
            }
        )
    )


def test_redact_api_key() -> None:
    result = redactor().redact({"token": "sk-test_123"})

    assert result["token"] == "[REDACTED:api_key]"


def test_redact_email() -> None:
    result = redactor().redact({"message": "send to user@example.com"})

    assert result["message"] == "send to [REDACTED:email]"


def test_preserve_non_secret_text() -> None:
    result = redactor().redact({"message": "normal operational text"})

    assert result["message"] == "normal operational text"
