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
    """Create the Web Agent LLM with automatic provider fallback."""
    global router
    groq_key = os.getenv("GROQ_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")

    if not groq_key:
        raise ValueError("GROQ_API_KEY is missing from .env")
    if not gemini_key:
        raise ValueError("GEMINI_API_KEY is missing from .env")

    temperature = float(os.getenv("WEB_LLM_TEMPERATURE", "0"))
    timeout = float(os.getenv("WEB_LLM_TIMEOUT", "30"))
    if router is None:
        router = Router(
            model_list=[
                {
                    "model_name": "web-primary",
                    "litellm_params": {
                        "model": "groq/openai/gpt-oss-20b",
                        "api_key": groq_key,
                        "timeout": timeout,
                    },
                },
                {
                    "model_name": "web-fallback",
                    "litellm_params": {
                        "model": "gemini/gemini-2.5-flash",
                        "api_key": gemini_key,
                        "timeout": timeout,
                    },
                },
            ],
            fallbacks=[
                {"web-primary": ["web-fallback"]}
            ],
            num_retries=1,
        )
    return ChatLiteLLMRouter(
        router=router,
        kwargs={
            "model": "web-primary",
            "temperature": temperature,
        },
    )