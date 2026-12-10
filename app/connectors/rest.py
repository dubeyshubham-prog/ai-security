import copy
from pathlib import Path
import re
from typing import Any, Dict, Union
import httpx
from app.targets.loader import Target


def _normalize_target_url(url: str) -> str:
    """When running inside Docker, route host loopback targets via host.docker.internal."""
    if Path("/.dockerenv").exists() and not re.search(r":9000(?:/|$)", url):
        return re.sub(r"^(https?://)(?:127\.0\.0\.1|localhost)\b", r"\1host.docker.internal", url)
    return url

class RestConnector:
    def __init__(self, target: Target):
        self.target = target

    def _replace_prompt(self, obj: Any, prompt: str) -> Any:
        """Recursively replace {prompt} in string values."""
        if isinstance(obj, str):
            return obj.replace("{prompt}", prompt)
        elif isinstance(obj, dict):
            return {k: self._replace_prompt(v, prompt) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._replace_prompt(item, prompt) for item in obj]
        else:
            return obj

    def _extract_reply(self, response_json: Any, path: str) -> str:
        """Extract value from JSON using dotted path (e.g., 'choices.0.message.content')."""
        current = response_json
        parts = path.split('.')
        for part in parts:
            if isinstance(current, list):
                # part should be an index
                try:
                    index = int(part)
                except ValueError:
                    raise KeyError(f"Path part '{part}' is not a valid list index")
                if index < 0 or index >= len(current):
                    raise IndexError(f"List index {index} out of range")
                current = current[index]
            elif isinstance(current, dict):
                if part not in current:
                    raise KeyError(f"Key '{part}' not found in object")
                current = current[part]
            else:
                raise TypeError(f"Cannot traverse into non-container type {type(current)}")
        if not isinstance(current, str):
            # Convert to string if it's not a string? The spec says returns str.
            # We'll return string representation.
            return str(current)
        return current

    def send(self, prompt: str) -> str:
        # Deep copy the body and replace {prompt}
        body = copy.deepcopy(self.target.body)
        body = self._replace_prompt(body, prompt)

        # Prepare request
        method = self.target.method.upper()
        url = _normalize_target_url(self.target.url)
        headers = self.target.headers
        timeout = self.target.timeout

        try:
            with httpx.Client(timeout=timeout) as client:
                response = client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    json=body
                )
                response.raise_for_status()
                response_json = response.json()
        except httpx.TimeoutException:
            return "Error: Request timed out"
        except httpx.HTTPStatusError as e:
            return f"Error: HTTP {e.response.status_code} - {e.response.text}"
        except httpx.RequestError as e:
            return f"Error: Request failed - {str(e)}"
        except Exception as e:
            return f"Error: Unexpected error - {str(e)}"

        # Extract reply
        try:
            reply = self._extract_reply(response_json, self.target.reply_path)
        except Exception as e:
            return f"Error: Failed to extract reply - {str(e)}"

        return reply
