
import os
from pathlib import Path

from dotenv import load_dotenv
from langchain.chat_models import init_chat_model


PROJECT_ROOT = Path(__file__).resolve().parents[5]

load_dotenv(PROJECT_ROOT / ".env")


def build_network_llm():
    """Create the configured Network Agent LLM."""

    provider = os.getenv(
        "NETWORK_LLM_PROVIDER", "groq"
    ).strip().lower()

    model_name = os.getenv(
        "NETWORK_LLM_MODEL", "openai/gpt-oss-20b"
    )

    if not provider:
        raise ValueError(
            "NETWORK_LLM_PROVIDER cannot be empty"
        )

    kwargs = {
        "temperature": float(
            os.getenv("NETWORK_LLM_TEMPERATURE", "0")
        ),
        "timeout": float(
            os.getenv("NETWORK_LLM_TIMEOUT", "30")
        ),
        "max_retries": 1,
    }

    if provider == "groq":
        if not os.getenv("GROQ_API_KEY"):
            raise ValueError("GROQ_API_KEY is missing")

    elif provider == "openai":
        api_key = os.getenv("NETWORK_LLM_API_KEY")
        base_url = os.getenv("NETWORK_LLM_API_BASE")

        if not api_key or not base_url:
            raise ValueError(
                "Network API key or base URL is missing"
            )

        if (
            base_url.rstrip("/") == "https://api.packet.ai/v1"
            and model_name.strip().casefold()
            == "deepseek-v4.1-flash-1017"
        ):
            model_name = "deepseek-ai-deepseek-v4-1-flash-1017"

        kwargs["api_key"] = api_key
        kwargs["base_url"] = base_url

    return init_chat_model(
        model=model_name,
        model_provider=provider,
        **kwargs,
    )
