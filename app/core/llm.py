import os
import time
from typing import Optional
from openai import OpenAI, RateLimitError
from dotenv import load_dotenv

load_dotenv()

class LLMClient:
    def __init__(self):
        api_key = os.getenv("OPENROUTER_API_KEY")
        if not api_key:
            raise ValueError(
                "OPENROUTER_API_KEY environment variable is required. "
                "Please set it in your .env file or environment."
            )
        
        self.client = OpenAI(
            base_url="https://openrouter.ai/api/v1",
            api_key=api_key
        )
        
        self.model = os.getenv("LLM_MODEL", "nvidia/nemotron-3-ultra-550b-a55b:free")
    
    def ask(self, prompt: str, system: str = "You are a helpful assistant.") -> str:
        """
        Send a prompt to the LLM and return the response text.
        Retries up to 3 times with exponential backoff on RateLimitError.
        """
        max_retries = 3
        base_delay = 1  # seconds
        
        for attempt in range(max_retries):
            try:
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt}
                    ]
                )
                return response.choices[0].message.content
            except RateLimitError as e:
                if attempt == max_retries - 1:
                    raise RuntimeError(f"Rate limit exceeded after {max_retries} retries") from e
                
                delay = base_delay * (2 ** attempt)  # Exponential backoff: 1s, 2s, 4s
                time.sleep(delay)
            except Exception as e:
                raise RuntimeError(f"LLM request failed: {str(e)}") from e
        
        # This should never be reached due to the raise in the loop
        raise RuntimeError("Unexpected error in LLM request")

# Singleton instance for convenience
llm_client = LLMClient()

def ask(prompt: str, system: str = "You are a helpful assistant.") -> str:
    """Convenience function to use the singleton LLM client."""
    return llm_client.ask(prompt, system)
