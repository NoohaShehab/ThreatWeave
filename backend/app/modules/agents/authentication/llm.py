"""Groq LLM factory for the Authentication Agent."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from langchain_groq import ChatGroq


# ThreatWeave/
PROJECT_ROOT = Path(__file__).resolve().parents[5]

load_dotenv(PROJECT_ROOT / ".env")


def build_auth_llm() -> ChatGroq:
    """Create the LLM used by the Authentication Agent."""

    model_name = os.getenv(
        "AUTH_LLM_MODEL",
        "openai/gpt-oss-20b",
    )

    api_key = os.getenv("GROQ_API_KEY")

    if not api_key:
        raise ValueError(
            "GROQ_API_KEY is missing from .env"
        )

    return ChatGroq(
        model=model_name,
        api_key=api_key,
        temperature=float(
            os.getenv("AUTH_LLM_TEMPERATURE", "0")
        ),
        timeout=float(
            os.getenv("AUTH_LLM_TIMEOUT", "30")
        ),
        max_retries=1,
    )
