import yaml
from dataclasses import dataclass, field
from typing import Dict, Any, List
import os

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

def load_target(path: str) -> Target:
    with open(path, 'r') as f:
        data = yaml.safe_load(f)
    
    if not isinstance(data.get('authorized'), bool) or data['authorized'] is not True:
        raise ValueError("Target must have 'authorized: true' (boolean) to be loaded.")
    
    # Set defaults for optional fields
    target = Target(
        name=data['name'],
        url=data['url'],
        method=data.get('method', 'POST'),
        headers=data.get('headers', {}),
        body=data.get('body', {}),
        reply_path=data.get('reply_path', ''),
        timeout=data.get('timeout', 60),
        authorized=data['authorized'],
        secrets=data.get('secrets', [])
    )
    return target
