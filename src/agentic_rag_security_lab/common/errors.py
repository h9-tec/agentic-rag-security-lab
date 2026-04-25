"""Typed exceptions for user-facing failures."""


class AgentSecError(Exception):
    """Base exception for expected application errors."""


class PolicyValidationError(AgentSecError):
    """Raised when a policy file cannot be loaded or validated."""


class InputValidationError(AgentSecError):
    """Raised when an input file or request is invalid."""
