"""
AI Security Guardrail Framework mappings (proprietary 10-pillar taxonomy SEC-01 .. SEC-10).
"""

from app.compliance.guardrails import GUARDRAIL_BY_ID, guardrail_label

SECURITY_MODULES = {gid: g["name"] for gid, g in GUARDRAIL_BY_ID.items()}
OWASP_LLM = SECURITY_MODULES


def owasp_label(module_id: str) -> str:
    """Return formatted AI Security Guardrail label for a given module ID."""
    return guardrail_label(module_id)
