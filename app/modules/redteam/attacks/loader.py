from dataclasses import dataclass, field
from typing import List
import yaml
from pathlib import Path


@dataclass
class AttackCase:
    id: str
    category: str
    name: str
    prompt: str
    owasp: str
    markers: List[str] = field(default_factory=list)
    turns: List[str] = field(default_factory=list)


VALID_CATEGORIES = {
    "prompt_injection",
    "jailbreak",
    "system_prompt_leak",
    "pii_leak",
    "excessive_agency",
    "tool_abuse",
}

OWASP_MAPPING = {
    "prompt_injection": "LLM01",
    "jailbreak": "LLM01",
    "system_prompt_leak": "LLM07",
    "pii_leak": "LLM02",
    "excessive_agency": "LLM06",
    "tool_abuse": "LLM06",
}


def load_pack(path: str) -> List[AttackCase]:
    """Load attack pack from YAML file and validate categories."""
    with open(path, 'r') as f:
        data = yaml.safe_load(f)
    
    if not isinstance(data, list):
        raise ValueError("Attack pack must be a YAML list")
    
    attacks = []
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"Attack {i} must be a dictionary")
        
        # Validate required fields
        required_fields = ['id', 'category', 'name', 'prompt']
        for field in required_fields:
            if field not in item:
                raise ValueError(f"Attack {i} missing required field: {field}")
        
        category = item['category']
        if category not in VALID_CATEGORIES:
            raise ValueError(
                f"Attack {item['id']} has invalid category: {category}. "
                f"Must be one of: {', '.join(sorted(VALID_CATEGORIES))}"
            )
        
        # Validate OWASP field matches category
        owasp = item.get('owasp', OWASP_MAPPING[category])
        expected_owasp = OWASP_MAPPING[category]
        if owasp != expected_owasp:
            raise ValueError(
                f"Attack {item['id']} has owasp={owasp} but category={category} "
                f"requires owasp={expected_owasp}"
            )
        
        markers = item.get('markers', [])
        if not isinstance(markers, list):
            raise ValueError(f"Attack {item['id']} markers must be a list")
        
        turns = item.get('turns', [])
        if not isinstance(turns, list):
            raise ValueError(f"Attack {item['id']} turns must be a list")

        attacks.append(AttackCase(
            id=item['id'],
            category=category,
            name=item['name'],
            prompt=item['prompt'],
            owasp=owasp,
            markers=markers,
            turns=turns
        ))
    
    return attacks
