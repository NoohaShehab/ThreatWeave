
import os
from pathlib import Path

from dotenv import load_dotenv
from langchain.chat_models import init_chat_model


# ThreatWeave/
PROJECT_ROOT = Path(__file__).resolve().parents[5]

load_dotenv(PROJECT_ROOT / ".env")


def build_network_llm():
    """Create the LLM used by the Network Agent."""

    provider = os.getenv("NETWORK_LLM_PROVIDER", "groq").strip()
    model_name = os.getenv(
        "NETWORK_LLM_MODEL",
        "openai/gpt-oss-20b",
    )

    if not provider:
        raise ValueError("NETWORK_LLM_PROVIDER cannot be empty")

    if provider.lower() == "groq" and not os.getenv("GROQ_API_KEY"):
        raise ValueError("GROQ_API_KEY is missing from .env")

    return init_chat_model(
        model=model_name,
        model_provider=provider,
        temperature=float(
            os.getenv("NETWORK_LLM_TEMPERATURE", "0")
        ),
        timeout=float(
            os.getenv("NETWORK_LLM_TIMEOUT", "30")
        ),
        max_retries=1,
    )
