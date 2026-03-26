"""Exceptions for the LLM decision layer."""


class LLMGenerationError(Exception):
    """Raised when the LLM provider fails or returns unusable output."""


class LLMParseError(Exception):
    """Raised when model output cannot be parsed into a valid decision."""
