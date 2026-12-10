import os
import time
from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI, RateLimitError

_ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(_ENV_PATH if _ENV_PATH.exists() else None)

PROVIDER = os.getenv("LLM_PROVIDER", "openrouter").lower()

if PROVIDER == "gemini":
    _key = os.getenv("GEMINI_API_KEY")
    _base = "https://generativelanguage.googleapis.com/v1beta/openai/"
    _default = "gemini-flash-lite-latest"
elif PROVIDER == "ollama":
    _key, _base = "ollama", "http://localhost:11434/v1"
    _default = "llama3.2:3b"
else:
    _key = os.getenv("OPENROUTER_API_KEY")
    _base = "https://openrouter.ai/api/v1"
    _default = "nvidia/nemotron-3-ultra-550b-a55b:free"

MODEL = os.getenv("LLM_MODEL", _default)
_client = OpenAI(base_url=_base, api_key=_key) if _key else None


def is_llm_configured() -> bool:
    """Return True if an LLM provider key/endpoint is configured."""
    return _client is not None


def ask(prompt: str, system: str = "You are a helpful assistant.") -> str:
    if _client is None:
        raise RuntimeError(f"API key for LLM_PROVIDER='{PROVIDER}' not configured in .env")
    for attempt in range(3):
        try:
            resp = _client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
            )
            return resp.choices[0].message.content or ""
        except RateLimitError:
            time.sleep(10 * (attempt + 1))
    raise RuntimeError("Rate limited, try again later.")
