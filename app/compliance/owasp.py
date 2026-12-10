"""
OWASP LLM Top 10 compliance mappings.

NOTE: These names must be verified against the current official OWASP LLM Top 10
as the list may be updated periodically. Always cross-reference with the latest
OWASP publication before relying on these mappings for compliance reporting.
"""

OWASP_LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


def owasp_label(owasp_id: str) -> str:
    """
    Return a formatted label for an OWASP LLM Top 10 ID.
    
    Args:
        owasp_id: The OWASP identifier (e.g., "LLM01")
        
    Returns:
        Formatted string like "LLM01: Prompt Injection" if known,
        otherwise returns the original ID.
    """
    name = OWASP_LLM.get(owasp_id)
    if name:
        return f"{owasp_id}: {name}"
    return owasp_id
