"""Prompt definitions for the ThreatWeave Correlator."""

from app.modules.correlation.prompts.correlation_prompt import (
    CORRELATOR_REASONING_SYSTEM_PROMPT,
    CORRELATOR_TOOL_SYSTEM_PROMPT,
    build_correlation_payload,
)

__all__ = [
    "CORRELATOR_REASONING_SYSTEM_PROMPT",
    "CORRELATOR_TOOL_SYSTEM_PROMPT",
    "build_correlation_payload",
]
