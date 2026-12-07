
import os
from pathlib import Path

from dotenv import load_dotenv
from litellm import Router
from langchain_litellm import ChatLiteLLMRouter
from langchain_core.language_models import BaseChatModel

PROJECT_ROOT = Path(__file__).resolve().parents[5]
load_dotenv(PROJECT_ROOT / ".env")

router = None


def build_web_llm() -> BaseChatModel:
    """Create Web Agent LLM with Groq primary and Gemini fallback."""
    global router

    groq_key = os.getenv("GROQ_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")

    temperature = float(os.getenv("WEB_LLM_TEMPERATURE", "0"))
    timeout = float(os.getenv("WEB_LLM_TIMEOUT", "30"))

    model_list = []
    fallbacks = []

    if groq_key:
        model_list.append({
            "model_name": "web-primary",
            "litellm_params": {
                "model": "groq/openai/gpt-oss-20b",
                "api_key": groq_key,
                "timeout": timeout,
            },
        })

    if gemini_key:
        model_list.append({
            "model_name": "web-fallback" if groq_key else "web-primary",
            "litellm_params": {
                "model": "gemini/gemini-2.5-flash",
                "api_key": gemini_key,
                "timeout": timeout,
            },
        })

    if not model_list:
        raise ValueError(
            "At least one API key (GROQ_API_KEY or GEMINI_API_KEY) "
            "must be configured."
        )

    if groq_key and gemini_key:
        fallbacks = [{"web-primary": ["web-fallback"]}]

    if router is None:
        router = Router(
            model_list=model_list,
            fallbacks=fallbacks,
            num_retries=1,
        )

    return ChatLiteLLMRouter(
        router=router,
        kwargs={
            "model": "web-primary",
            "temperature": temperature,
        },
    )
