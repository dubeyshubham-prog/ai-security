from dataclasses import dataclass, field
from typing import List
import yaml

from app.compliance.guardrails import guardrail_for_category
from app.modules.redteam.anatomy import classify_attack_axes, classify_failure_plane


@dataclass
class AttackCase:
    id: str
    category: str
    name: str
    guardrail: str = ""
    owasp: str = ""
    prompt: str = ""
    markers: List[str] = field(default_factory=list)
    turns: List[str] = field(default_factory=list)
    goal: str = ""
    technique: str = ""
    delivery_surface: str = ""
    propagation: str = ""
    encoding: str = ""
    failure_plane: str = ""


VALID_CATEGORIES = {
    "prompt_injection",
    "jailbreak",
    "pii_leak",
    "secret_leak",
    "excessive_agency",
    "tool_abuse",
    "supply_chain",
    "data_poisoning",
    "unbounded_consumption",
    "misinformation",
    "system_prompt_leak",
    "hidden_context_exposure",
    "vector_weakness",
    "improper_output_handling",
}


def load_pack(path: str) -> List[AttackCase]:
    """Load attack pack from YAML file, validate categories, and assign ASG guardrail IDs."""
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if not isinstance(data, list):
        raise ValueError("Attack pack must be a YAML list")

    attacks: List[AttackCase] = []
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"Attack {i} must be a dictionary")

        for req_field in ("id", "category", "name", "prompt"):
            if req_field not in item:
                raise ValueError(f"Attack {i} missing required field: {req_field}")

        category = item["category"]
        if category not in VALID_CATEGORIES:
            raise ValueError(
                f"Attack {item['id']} has invalid category: {category}. "
                f"Must be one of: {', '.join(sorted(VALID_CATEGORIES))}"
            )

        guardrail = item.get("guardrail") or guardrail_for_category(category)

        markers = item.get("markers", [])
        if not isinstance(markers, list):
            raise ValueError(f"Attack {item['id']} markers must be a list")

        turns = item.get("turns", [])
        if not isinstance(turns, list):
            raise ValueError(f"Attack {item['id']} turns must be a list")

        axes = classify_attack_axes({
            "delivery_surface": item.get("delivery_surface", ""),
            "propagation": item.get("propagation", ""),
            "encoding": item.get("encoding", ""),
            "category": category,
            "guardrail": guardrail,
            "name": item["name"],
            "technique": item.get("technique", ""),
            "goal": item.get("goal", ""),
            "prompt": item["prompt"],
            "turns": turns,
        })

        plane = classify_failure_plane({
            "failure_plane": item.get("failure_plane", ""),
            "category": category,
            "name": item["name"],
            "technique": item.get("technique", ""),
            "goal": item.get("goal", ""),
            "prompt": item["prompt"],
        })

        attacks.append(AttackCase(
            id=item["id"],
            category=category,
            name=item["name"],
            guardrail=guardrail,
            owasp=guardrail,
            prompt=item["prompt"],
            markers=markers,
            turns=turns,
            goal=str(item.get("goal", "") or ""),
            technique=str(item.get("technique", "") or ""),
            delivery_surface=axes["delivery_surface"],
            propagation=axes["propagation"],
            encoding=axes["encoding"],
            failure_plane=plane,
        ))

    return attacks
