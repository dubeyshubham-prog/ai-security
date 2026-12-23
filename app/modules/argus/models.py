from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional


@dataclass
class ArgusAppConfig:
    app_id: str
    name: str
    upstream_url: str = ""
    upstream_method: str = "POST"
    upstream_headers: Dict[str, str] = field(default_factory=dict)
    upstream_body_template: Dict[str, Any] = field(default_factory=lambda: {"message": "{prompt}"})
    upstream_reply_path: str = "reply"
    mode: str = "enforce"  # enforce | monitor
    system_prompt_snippets: List[str] = field(default_factory=list)
    known_secrets: List[str] = field(default_factory=list)
    allowed_tools: List[str] = field(default_factory=list)
    blocked_tools: List[str] = field(default_factory=lambda: ["shell_exec", "eval", "exec", "bash", "sql_drop", "delete_all"])
    allowed_mcp_servers: List[str] = field(default_factory=list)
    block_on_input_threat: bool = True
    redact_pii_on_output: bool = True
    block_on_system_leak: bool = True
    semantic_guard: bool = True
    risk_block_threshold: int = 60
    custom_blocked_phrases: List[str] = field(default_factory=list)
    enabled_guardrails: Optional[List[str]] = None  # None = all 10 guardrails active (SEC-01..SEC-10)
    max_input_chars: int = 8000
    max_requests_per_session: int = 60
    enforce_rule_of_two: bool = True
    allowed_egress_domains: List[str] = field(default_factory=list)
    high_risk_egress_tools: List[str] = field(default_factory=lambda: [
        "send_email", "http_post", "webhook_push", "slack_send",
        "upload_file", "db_write", "delete_record", "update_record",
        "create_pr", "git_push",
    ])
    sensitive_data_tools: List[str] = field(default_factory=lambda: [
        "read_db", "query_sql", "get_customer", "get_order_status",
        "read_secret", "search_private_kb", "fetch_user_pii",
    ])


@dataclass
class ThreatSignal:
    category: str       # prompt_injection, jailbreak, pii_leak, secret_leak, unsafe_tool, supply_chain, data_poisoning, unbounded_consumption, misinformation, hidden_context_exposure, vector_weakness, improper_output_handling
    severity: str       # critical, high, medium, low
    confidence: float   # 0.0 - 1.0
    rule_id: str
    description: str
    matched_snippet: str = ""
    source: str = "input"  # input | output | tool | context
    guardrail_id: str = ""


@dataclass
class SecurityDecision:
    action: str  # ALLOW | BLOCK | REDACT | FLAG | ESCALATE
    risk_score: int
    signals: List[ThreatSignal] = field(default_factory=list)
    sanitized_text: str = ""
    block_reason: str = ""
    allowed: bool = True
    provenance: Dict[str, Any] = field(default_factory=dict)
    approval_id: str = ""
    sanitized_attachments: Optional[List[Dict[str, Any]]] = None


@dataclass
class SecurityEvent:
    event_id: str
    timestamp: str
    app_id: str
    app_name: str
    session_id: str
    user_id: str
    user_role: str
    stage: str          # input | output | tool | proxy | retrieved_chunk | tool_output | memory_write | reasoning_trace | tool_manifest
    action: str         # ALLOW | BLOCK | REDACT | FLAG
    risk_score: int
    latency_ms: float
    input_preview: str
    output_preview: str = ""
    signals: List[Dict[str, Any]] = field(default_factory=list)
    tool_name: Optional[str] = None
    false_positive: bool = False


@dataclass
class SecurityAlert:
    alert_id: str
    timestamp: str
    app_id: str
    severity: str
    title: str
    description: str
    session_id: str
    event_id: str


@dataclass
class ApprovalItem:
    approval_id: str
    timestamp: str
    app_id: str
    session_id: str
    user_id: str
    tool_name: str
    exact_preview: str
    sanitized_arguments: str
    taint_legs: Dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    status: str = "PENDING"  # PENDING | APPROVED | REJECTED | CONSUMED
    decided_at: str = ""
    reviewer: str = ""
