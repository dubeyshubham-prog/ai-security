import os
import time
from dotenv import load_dotenv
from openai import OpenAI, RateLimitError

load_dotenv()

PROVIDER = os.getenv("LLM_PROVIDER", "openrouter").lower()

if PROVIDER == "gemini":
    _key = os.getenv("GEMINI_API_KEY")
    _base = "https://generativelanguage.googleapis.com/v1beta/openai/"
    _default = "gemini-3.5-flash-lite"
    if not _key:
        raise RuntimeError("GEMINI_API_KEY not found in .env")
elif PROVIDER == "ollama":
    _key, _base = "ollama", "http://localhost:11434/v1"
    _default = "llama3.2:3b"
else:
    _key = os.getenv("OPENROUTER_API_KEY")
    _base = "https://openrouter.ai/api/v1"
    _default = "nvidia/nemotron-3-ultra-550b-a55b:free"
    if not _key:
        raise RuntimeError("OPENROUTER_API_KEY not found in .env")

MODEL = os.getenv("LLM_MODEL", _default)
client = OpenAI(base_url=_base, api_key=_key)


def ask(prompt: str, system: str = "You are a helpful assistant.") -> str:
    for attempt in range(3):
        try:
            resp = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
            )
            return resp.choices[0].message.content
        except RateLimitError:
            time.sleep(10 * (attempt + 1))
    raise RuntimeError("Rate limited, try again later.")
