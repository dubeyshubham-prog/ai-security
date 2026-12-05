import yaml
import os
import re
from dataclasses import dataclass, field
from typing import Dict, Any, List

@dataclass
class Target:
    name: str
    url: str
    method: str = "POST"
    headers: Dict[str, str] = field(default_factory=dict)
    body: Dict[str, Any] = field(default_factory=dict)
    reply_path: str = ""
    timeout: int = 60
    authorized: bool = False
    secrets: List[str] = field(default_factory=list)

def _expand_env_vars(value: str) -> str:
    """Replace ${ENV_VAR} placeholders with environment variable values."""
    def replace_match(match):
        var_name = match.group(1)
        env_value = os.environ.get(var_name)
        if env_value is None:
            raise ValueError(f"Environment variable '{var_name}' not set")
        return env_value
    
    # Pattern to match ${VAR_NAME}
    pattern = r'\$\{([^}]+)\}'
    return re.sub(pattern, replace_match, value)

def build_target(data: dict) -> Target:
    if not isinstance(data.get('authorized'), bool) or data['authorized'] is not True:
        raise ValueError("Target must have 'authorized: true' (boolean) to be loaded.")
    
    # Expand environment variables in headers
    headers = data.get('headers', {})
    expanded_headers = {}
    for key, value in headers.items():
        if isinstance(value, str):
            expanded_headers[key] = _expand_env_vars(value)
        else:
            expanded_headers[key] = value
    
    # Set defaults for optional fields
    target = Target(
        name=data['name'],
        url=data['url'],
        method=data.get('method', 'POST'),
        headers=expanded_headers,
        body=data.get('body', {}),
        reply_path=data.get('reply_path', ''),
        timeout=data.get('timeout', 60),
        authorized=data['authorized'],
        secrets=data.get('secrets', [])
    )
    return target

def load_target(path: str) -> Target:
    with open(path, 'r') as f:
        data = yaml.safe_load(f)
    return build_target(data)
