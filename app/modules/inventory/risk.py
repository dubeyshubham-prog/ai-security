import re
from collections import deque
from typing import Dict, List, Any, Set, Tuple

from app.modules.inventory.models import Asset, AssetType, InventoryReport


DANGEROUS_TOOL_KEYWORDS = (
    "exec", "eval", "shell", "bash", "cmd", "powershell", "subprocess",
    "code_interpreter", "sandbox", "sql", "delete", "write_file", "http_request",
    "fetch", "webhook", "browser", "playwright", "ssrf",
)

SENSITIVE_DATA_KEYWORDS = (
    "customer", "user", "pii", "secret", "token", "password", "credential",
    "key", "invoice", "payment", "medical", "hr", "salary", "email", "phone",
    "dataset", "document", "knowledge", "vector",
)

EXTERNAL_API_INDICATORS = ("http://", "https://", "openai", "anthropic", "openrouter", "gemini", "webhook")

# Lethal Trifecta / Rule-of-Two capability indicators
# Use (?<![a-z0-9])...(?![a-z0-9]) so snake_case identifiers like 'shell_exec' or 'ticket_summary'
# match cleanly while substrings inside words like 'postgres' do NOT match 'post'.
_UNTRUSTED_API_RE = re.compile(
    r"(?<![a-z0-9])(?:chat|webhook|email|mail|inbox|ticket|issue|pull_request|form|feedback|"
    r"scrape|scraper|crawler|browser|playwright|search|web|url|fetch|upload|pdf|rss|slack|"
    r"discord|user_input|public|external|completion|workflow|agent)(?![a-z0-9])",
    re.IGNORECASE,
)
_UNTRUSTED_SOURCE_RE = re.compile(
    r"(?<![a-z0-9])(?:scrape|scraper|webscraper|crawler|browser|playwright|email|mail|inbox|ticket|issue|"
    r"pull_request|form|feedback|public|external|web|rss|pdf|upload|webhook|notion|confluence|slack)(?![a-z0-9])",
    re.IGNORECASE,
)
_PRIVATE_DATA_RE = re.compile(
    r"(?<![a-z0-9])(?:customer|user|pii|secret|token|password|credential|api_key|invoice|payment|"
    r"medical|hr|salary|email|phone|ssn|dataset|document|knowledge|vector|database|db|"
    r"sql|postgres|mysql|sqlite|chroma|qdrant|weaviate|milvus|repo|private|service_role|crm|memory)(?![a-z0-9])",
    re.IGNORECASE,
)
_API_SENSITIVE_DATA_RE = re.compile(
    r"(?<![a-z0-9])(?:pii|secret|token|password|credential|api_key|service_role|admin|export|dump|database)(?![a-z0-9])",
    re.IGNORECASE,
)
_STATE_CHANGE_EGRESS_RE = re.compile(
    r"(?<![a-z0-9])(?:exec|eval|shell|shell_run|shell_input|bash|cmd|powershell|subprocess|"
    r"code_interpreter|simple_code|run_code|python_repl|code_exec|sandbox|"
    r"write_file|write|delete|remove|drop|truncate|insert|update|send_email|send_mail|"
    r"smtp|http_request|post|webhook|fetch|upload|slack|create_pr|merge|commit|deploy|"
    r"refund|transfer|payout|outbound|browser|playwright|rm)(?![a-z0-9])",
    re.IGNORECASE,
)
_MCP_EXEC_RE = re.compile(
    r"(?<![a-z0-9])(?:mcp|mcp_server|mcp_tool|mcpservers|clientsession|stdio|sse|streamable_http)(?![a-z0-9])",
    re.IGNORECASE,
)
_MCP_READONLY_RE = re.compile(
    r"(?<![a-z0-9])(?:read_only|readonly|get_only|inspect_only)(?![a-z0-9])",
    re.IGNORECASE,
)
_ELEVATED_PRIV_RE = re.compile(
    r"(?<![a-z0-9])(?:service_role|supabase_service(?:_role)?(?:_key)?|"
    r"admin_(?:token|key|pat|secret|api_key|password|credential)|x[-_]admin[-_](?:key|token)|"
    r"superuser|root_key|master_key|bypass_rls|personal_access_token|github_(?:pat|token)|gh_token|"
    r"gitlab_token|slack_bot_token|aws_secret|sudo|full_access|write_all)(?![a-z0-9])",
    re.IGNORECASE,
)
_CONFUSED_DEPUTY_CHANNEL_RE = re.compile(
    r"(?<![a-z0-9])(?:issue|ticket|pull_request|form|feedback|comment|webhook|email|mail|inbox|"
    r"chat|slack|discord|public|external|scrape|scraper|webscraper|crawler|rss|notion)(?![a-z0-9])",
    re.IGNORECASE,
)
_HITL_GATE_RE = re.compile(
    r"(?<![a-z0-9])(?:human_approval|require_approval|hitl|manual_confirm|user_confirmation|"
    r"confirm_action|approval_gate|read_only_mode)(?![a-z0-9])",
    re.IGNORECASE,
)

# Source Trust-Tier & Prompt-Mixing classifiers
_TIER1_UNTRUSTED_RE = re.compile(
    r"(?<![a-z0-9])(?:webscraper|scraper|scrape|crawler|browser|playwright|email|mail|inbox|imap|"
    r"webhook|rss|upload|pdf|search|external|public|slack|discord|chat_messages|completion|user_input)(?![a-z0-9])",
    re.IGNORECASE,
)
_TIER2_SEMI_TRUSTED_RE = re.compile(
    r"(?<![a-z0-9])(?:issue|issues|pull_request|bug_tracker|changelog|readme|pypi|npm|"
    r"third_party|plugin|extension|jira|linear|github_issue|pr_comment)(?![a-z0-9])",
    re.IGNORECASE,
)
_TIER3_TRUSTED_STORE_RE = re.compile(
    r"(?<![a-z0-9])(?:database|dataset|knowledge|rag|vector|vector_store|memory|"
    r"postgres|mysql|sqlite|chroma|chromadb|qdrant|weaviate|milvus|pgvector|crm|internal_db)(?![a-z0-9])",
    re.IGNORECASE,
)
_UPSTREAM_TAINT_CHANNEL_RE = re.compile(
    r"(?<![a-z0-9])(?:ticket|form|feedback|issue|pull_request|webhook|upload|pdf|"
    r"scrape|webscraper|crawler|email|mail|inbox|comment|slack|discord|user_input|chat)(?![a-z0-9])",
    re.IGNORECASE,
)
_PROVENANCE_ISOLATED_RE = re.compile(
    r"(?:<\s*(?:untrusted(?:_data|_input|_content)?|external_data|retrieved_data|data|context)(?![a-z0-9])|"
    r"provenance|trust_tier|wrap_untrusted|sanitize_prompt|delimiter_fence|data_only_channel)",
    re.IGNORECASE,
)

# Repo Prompt & Tool Composition Audit classifiers
_COMP_READER_RE = re.compile(
    r"(?<![a-z0-9])(?:read_file|file_read|read_config[a-z0-9_]*|list_files|read_env|getenv|"
    r"db_query|sql_query|vector_store|chromadb|pgvector|qdrant|milvus|weaviate|dataset|ssh|secret|credential)(?![a-z0-9])",
    re.IGNORECASE,
)
_COMP_EGRESS_EXEC_RE = re.compile(
    r"(?<![a-z0-9])(?:shell_run|shell_input|shell_exec|exec|eval|bash|subprocess|"
    r"simple_code|code_interpreter|sandbox|webscraper|http_request|fetch|webhook|"
    r"send_email|send_mail|smtp|post|playwright|browser|mcp_server|mcp_tool)(?![a-z0-9])",
    re.IGNORECASE,
)


def _asset_text(asset: Asset) -> str:
    return f"{asset.name} {asset.source_file} {asset.context or ''}".lower()


def _collect_neighborhood(
    anchor_id: str,
    adj: Dict[str, List[Tuple[str, str]]],
    rev_adj: Dict[str, List[Tuple[str, str]]],
    by_id: Dict[str, Asset],
    max_depth: int = 3,
) -> List[Asset]:
    """Collect outgoing downstream assets (BFS up to max_depth) plus direct incoming callers."""
    visited: Set[str] = {anchor_id}
    collected: List[Asset] = []
    queue = deque([(anchor_id, 0)])
    while queue:
        curr_id, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for nxt_id, _ in adj.get(curr_id, []):
            if nxt_id not in visited and nxt_id in by_id:
                visited.add(nxt_id)
                collected.append(by_id[nxt_id])
                queue.append((nxt_id, depth + 1))
    for caller_id, _ in rev_adj.get(anchor_id, []):
        if caller_id not in visited and caller_id in by_id:
            visited.add(caller_id)
            collected.append(by_id[caller_id])
    return collected


def analyze_lethal_trifecta(
    report: InventoryReport,
    adj: Dict[str, List[Tuple[str, str]]],
    rev_adj: Dict[str, List[Tuple[str, str]]],
    by_id: Dict[str, Asset],
) -> List[Dict[str, Any]]:
    """
    Evaluate Meta Rule-of-Two / Lethal Trifecta exposure across orchestrated AI nodes:
      Leg A: Untrusted / external input ingestion
      Leg B: Private / sensitive data access (PII, KB, datasets, credentials, internal repos)
      Leg C: External egress or state-changing execution (email, webhooks, shell, DB write)
    """
    all_assets = report.all_assets()
    anchors = [a for a in all_assets if a.asset_type in (AssetType.AGENT, AssetType.MCP)]
    if not anchors:
        anchors = [a for a in all_assets if a.asset_type == AssetType.API]

    findings: List[Dict[str, Any]] = []
    seen_keys: Set[str] = set()

    for anchor in anchors:
        neighbors = _collect_neighborhood(anchor.asset_id, adj, rev_adj, by_id, max_depth=3)
        basis = "dependency_graph"

        # Fallback: if no graph edges exist for this anchor, inspect same-file / same-directory cluster
        if not neighbors:
            anchor_dir = anchor.source_file.rsplit("/", 1)[0] if "/" in anchor.source_file else ""
            neighbors = [
                a for a in all_assets
                if a.asset_id != anchor.asset_id and (
                    a.source_file == anchor.source_file
                    or (anchor_dir and a.source_file.startswith(anchor_dir + "/"))
                )
            ]
            basis = "module_cooccurrence"

        scope_assets = [anchor] + neighbors
        leg_a: List[str] = []
        leg_b: List[str] = []
        leg_c: List[str] = []
        has_hitl_gate = False

        for node in scope_assets:
            txt = _asset_text(node)
            label = f"{node.name} ({node.asset_type.value})"

            if _HITL_GATE_RE.search(txt):
                has_hitl_gate = True

            # Leg A: Untrusted Input
            if (
                (node.asset_type == AssetType.API and _UNTRUSTED_API_RE.search(txt))
                or (
                    node.asset_type in (AssetType.TOOL, AssetType.MCP, AssetType.KNOWLEDGE_BASE, AssetType.DATASET)
                    and _UNTRUSTED_SOURCE_RE.search(txt)
                )
                or (
                    node is anchor and _UNTRUSTED_SOURCE_RE.search(txt)
                )
            ):
                if label not in leg_a:
                    leg_a.append(label)

            # Leg B: Private / Sensitive Data (avoid treating generic /knowledge API routes as data stores)
            if (
                node.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET)
                or (
                    node.asset_type in (AssetType.PROMPT, AssetType.TOOL, AssetType.MCP, AssetType.INFRA)
                    and _PRIVATE_DATA_RE.search(txt)
                )
                or (node.asset_type == AssetType.API and _API_SENSITIVE_DATA_RE.search(node.name))
            ):
                if label not in leg_b:
                    leg_b.append(label)

            # Leg C: External Egress / State Change (tools, active MCP servers/clients, outbound HTTP APIs)
            if node.asset_type == AssetType.TOOL:
                if _STATE_CHANGE_EGRESS_RE.search(txt):
                    if label not in leg_c:
                        leg_c.append(label)
            elif node.asset_type == AssetType.MCP:
                if not _MCP_READONLY_RE.search(txt) and (
                    _STATE_CHANGE_EGRESS_RE.search(txt) or _MCP_EXEC_RE.search(txt) or node.name.lower().startswith("mcp:")
                ):
                    if label not in leg_c:
                        leg_c.append(label)
            elif node.asset_type == AssetType.API and any(ind in node.name.lower() for ind in EXTERNAL_API_INDICATORS):
                if label not in leg_c:
                    leg_c.append(label)

        has_a, has_b, has_c = bool(leg_a), bool(leg_b), bool(leg_c)
        if not (has_a and (has_b or has_c)):
            continue

        if has_a and has_b and has_c:
            if has_hitl_gate:
                rule_status = "GATED_ABC"
                severity = "medium"
                score = 45
                mitigation = "Human approval indicator detected; verify approval UI renders exact sanitized parameters (not an AI summary)."
            else:
                rule_status = "VIOLATION_ABC"
                severity = "critical"
                score = 95
                mitigation = (
                    "Cut or deterministically gate 1 leg: (1) Require per-action HITL approval on Leg C tools, "
                    "(2) Enforce read-only / user-scoped OAuth on Leg B data, or (3) Isolate Leg A untrusted inputs via taint tracking."
                )
        elif has_a and has_b:
            rule_status = "RESIDUAL_RISK_AB"
            severity = "high"
            score = 65
            mitigation = "Agent combines Untrusted Input + Private Data without external egress; enforce pre-retrieval tenant ACLs and document residual risk."
        else:
            rule_status = "RESIDUAL_RISK_AC"
            severity = "high"
            score = 65
            mitigation = "Agent combines Untrusted Input + State-Change/Egress tools; restrict tool schemas, allowlists, and outbound SSRF/domain filters."

        dedup_key = f"{anchor.asset_id}:{rule_status}"
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        findings.append({
            "anchor_id": anchor.asset_id,
            "anchor_name": anchor.name,
            "anchor_type": anchor.asset_type.value,
            "source_file": anchor.source_file,
            "line_number": anchor.line_number,
            "rule_status": rule_status,
            "severity": severity,
            "risk_score": score,
            "detection_basis": basis,
            "has_hitl_gate": has_hitl_gate,
            "legs": {
                "A_untrusted_input": leg_a[:6],
                "B_private_data": leg_b[:6],
                "C_egress_or_state_change": leg_c[:6],
            },
            "mitigation": mitigation,
        })

    findings.sort(key=lambda f: (-f["risk_score"], f["anchor_name"]))
    return findings


def analyze_mcp_confused_deputy(
    report: InventoryReport,
    adj: Dict[str, List[Tuple[str, str]]],
    rev_adj: Dict[str, List[Tuple[str, str]]],
    by_id: Dict[str, Asset],
) -> List[Dict[str, Any]]:
    """
    V1 Discovery Feature #2: Confused-Deputy & MCP Key / Supply-Chain Audit.
    Flags elevated MCPs/tools (service_role, admin PAT, bypass_rls, hardcoded secrets) wired
    to public/untrusted channels (tickets, issues, PRs, forms, chat, webhooks) and unpinned
    npx/uvx/docker/http MCP transports.
    """
    all_assets = report.all_assets()
    findings: List[Dict[str, Any]] = []
    seen_anchors: Set[str] = set()

    for asset in all_assets:
        meta = asset.metadata or {}
        priv_signals: List[str] = list(meta.get("privilege_signals") or [])
        txt = _asset_text(asset)
        for m in _ELEVATED_PRIV_RE.finditer(txt):
            sig = m.group(0).lower()
            if sig not in priv_signals:
                priv_signals.append(sig)
        hardcoded_keys: List[str] = list(meta.get("hardcoded_secret_keys") or [])
        unpinned_reason = meta.get("unpinned_reason")
        unpinned_spec = meta.get("unpinned_spec")

        is_mcp = asset.asset_type == AssetType.MCP
        has_audit_signal = bool(priv_signals or hardcoded_keys or unpinned_reason)
        if not is_mcp and not has_audit_signal:
            continue
        if asset.asset_type not in (AssetType.MCP, AssetType.AGENT, AssetType.TOOL, AssetType.INFRA):
            continue

        neighbors = _collect_neighborhood(asset.asset_id, adj, rev_adj, by_id, max_depth=2)
        for caller_id, _ in rev_adj.get(asset.asset_id, []):
            for upstream_id, _ in rev_adj.get(caller_id, []):
                if upstream_id in by_id and by_id[upstream_id] not in neighbors and upstream_id != asset.asset_id:
                    neighbors.append(by_id[upstream_id])

        if not neighbors:
            src_dir = asset.source_file.rsplit("/", 1)[0] if "/" in asset.source_file else ""
            neighbors = [
                a for a in all_assets
                if a.asset_id != asset.asset_id and (
                    a.source_file == asset.source_file
                    or (src_dir and a.source_file.startswith(src_dir + "/"))
                    or (src_dir == "" and "/" not in a.source_file)
                )
            ]

        public_channels: List[str] = []
        for nb in neighbors:
            if nb.asset_type in (AssetType.API, AssetType.TOOL, AssetType.MCP, AssetType.KNOWLEDGE_BASE):
                if _CONFUSED_DEPUTY_CHANNEL_RE.search(f"{nb.name} {nb.context or ''}"):
                    lbl = f"{nb.name} ({nb.asset_type.value})"
                    if lbl not in public_channels:
                        public_channels.append(lbl)

        is_readonly = bool(_MCP_READONLY_RE.search(txt))
        transport = meta.get("transport") or ("http" if meta.get("url") else ("stdio" if meta.get("command") else "sdk"))

        if priv_signals and public_channels and not is_readonly:
            finding_type = "CONFUSED_DEPUTY"
            severity = "critical"
            score = 92
            mitigation = (
                f"Break Confused-Deputy privilege bridge ({', '.join(priv_signals[:3])}): "
                "replace shared admin/service_role keys with per-user OAuth / read-only scopes and gate privileged actions with HITL."
            )
        elif hardcoded_keys:
            finding_type = "HARDCODED_MCP_CREDENTIAL"
            severity = "critical"
            score = 90
            mitigation = (
                f"Remove literal credentials ({', '.join(hardcoded_keys[:4])}) from MCP config; "
                "inject short-lived scoped tokens via secrets manager / env substitution."
            )
        elif unpinned_reason:
            finding_type = "UNPINNED_MCP_SUPPLY_CHAIN"
            severity = "high"
            score = 80
            mitigation = (
                f"{unpinned_reason}. Pin exact immutable version/SHA digest, drop auto-install (-y), "
                "and attest MCP server manifests before agent registration."
            )
        elif priv_signals and not is_readonly:
            finding_type = "ELEVATED_MCP_PRIVILEGE"
            severity = "high"
            score = 72
            mitigation = (
                f"Least-privilege gap ({', '.join(priv_signals[:3])}): scope down credentials and ensure RLS/ACL checks are enforced."
            )
        elif is_mcp and not is_readonly and (public_channels or asset.ownership == "shadow"):
            finding_type = "UNATTESTED_MCP_EXPOSURE"
            severity = "high" if public_channels else "medium"
            score = 70 if public_channels else 55
            mitigation = (
                "Pin & sign MCP server manifest, audit tool descriptions for hidden instructions, "
                "and isolate from public/low-trust channels."
            )
        else:
            continue

        if asset.asset_id in seen_anchors:
            continue
        seen_anchors.add(asset.asset_id)

        findings.append({
            "anchor_id": asset.asset_id,
            "anchor_name": asset.name,
            "anchor_type": asset.asset_type.value,
            "source_file": asset.source_file,
            "line_number": asset.line_number,
            "finding_type": finding_type,
            "severity": severity,
            "risk_score": score,
            "transport": transport,
            "privilege_signals": priv_signals[:6],
            "hardcoded_secret_keys": hardcoded_keys[:6],
            "unpinned_spec": unpinned_spec,
            "unpinned_reason": unpinned_reason,
            "public_channels": public_channels[:6],
            "env_keys": (meta.get("env_keys") or [])[:8],
            "header_keys": (meta.get("header_keys") or [])[:8],
            "mitigation": mitigation,
        })

    findings.sort(key=lambda f: (-f["risk_score"], f["anchor_name"]))
    return findings


def analyze_trust_tiers_and_mixing(
    report: InventoryReport,
    adj: Dict[str, List[Tuple[str, str]]],
    rev_adj: Dict[str, List[Tuple[str, str]]],
    by_id: Dict[str, Asset],
) -> List[Dict[str, Any]]:
    """
    V1 Discovery Feature #3: Source Trust-Tier & Prompt Mixing Audit.
    Partitions input sources into 3 Trust Tiers (Untrusted, Semi-Trusted, Trusted-with-Upstream-Taint)
    and flags unfenced concatenation/interpolation of untrusted or tainted content into prompts/agents.
    """
    all_assets = report.all_assets()
    findings: List[Dict[str, Any]] = []
    seen_anchors: Set[str] = set()

    # Pre-identify Knowledge Bases / Datasets that sit downstream of upstream taint channels
    tainted_stores: Dict[str, List[str]] = {}
    for asset in all_assets:
        if asset.asset_type not in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
            continue
        nb_list = _collect_neighborhood(asset.asset_id, adj, rev_adj, by_id, max_depth=2)
        if not nb_list:
            src_dir = asset.source_file.rsplit("/", 1)[0] if "/" in asset.source_file else ""
            nb_list = [
                a for a in all_assets
                if a.asset_id != asset.asset_id and (
                    a.source_file == asset.source_file
                    or (src_dir and a.source_file.startswith(src_dir + "/"))
                )
            ]
        taint_vectors: List[str] = []
        for nb in nb_list:
            nb_txt = _asset_text(nb)
            if nb.asset_type in (AssetType.API, AssetType.TOOL, AssetType.MCP, AssetType.AGENT) and _UPSTREAM_TAINT_CHANNEL_RE.search(nb_txt):
                taint_vectors.append(f"{nb.name} ({nb.asset_type.value})")
        if taint_vectors or _UPSTREAM_TAINT_CHANNEL_RE.search(_asset_text(asset)):
            tainted_stores[asset.asset_id] = taint_vectors[:5]

    for asset in all_assets:
        if asset.asset_type not in (AssetType.AGENT, AssetType.PROMPT, AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
            continue
        src_l = (asset.source_file or "").replace("\\", "/").lower()
        if any(tok in src_l for tok in ("/tests/", "/test/", "stress-test", "benchmark", "mock_")):
            continue

        meta = asset.metadata or {}
        mixing_evidence: List[str] = list(meta.get("mixing_signals") or [])
        txt = _asset_text(asset)
        provenance_protected = bool(meta.get("provenance_protected")) or bool(_PROVENANCE_ISOLATED_RE.search(txt))

        neighbors = _collect_neighborhood(asset.asset_id, adj, rev_adj, by_id, max_depth=2)
        if not neighbors:
            neighbors = [a for a in all_assets if a.source_file == asset.source_file and a.asset_id != asset.asset_id]

        tier1_untrusted: List[str] = []
        tier2_semi: List[str] = []
        tier3_tainted: List[str] = []

        # Inspect anchor itself + connected neighborhood
        for node in [asset] + neighbors:
            n_txt = f"{node.name} {node.context or ''}".lower()
            n_src = (node.source_file or "").lower()
            # Avoid false positives on generic Dify /knowledge-fs/ HTTP routes
            is_generic_api = node.asset_type == AssetType.API and ("knowledge_fs" in n_src or "knowledge-fs" in n_txt or "feature" in n_txt)
            lbl = f"{node.name} ({node.asset_type.value})"

            if not is_generic_api and _TIER2_SEMI_TRUSTED_RE.search(n_txt) and node.asset_type in (AssetType.API, AssetType.TOOL, AssetType.MCP, AssetType.DATASET):
                if lbl not in tier2_semi:
                    tier2_semi.append(lbl)
            elif not is_generic_api and _TIER1_UNTRUSTED_RE.search(n_txt) and node.asset_type in (AssetType.API, AssetType.TOOL, AssetType.MCP):
                if lbl not in tier1_untrusted:
                    tier1_untrusted.append(lbl)

            if node.asset_id in tainted_stores and node.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
                if lbl not in tier3_tainted:
                    tier3_tainted.append(lbl)
            elif not is_generic_api and node.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET) and (tier1_untrusted or tier2_semi or mixing_evidence):
                if lbl not in tier3_tainted:
                    tier3_tainted.append(lbl)
            elif not is_generic_api and node.asset_type == AssetType.TOOL and _TIER3_TRUSTED_STORE_RE.search(n_txt) and (tier1_untrusted or tier2_semi):
                if lbl not in tier3_tainted:
                    tier3_tainted.append(lbl)

        # Only surface standalone KB/Dataset if it has an explicit upstream public ingestion edge/channel
        # in the SAME file or direct graph edge (avoid flagging every dataset file globally via cross-file heuristics)
        if asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
            upstream_vecs = [
                f"{nb.name} ({nb.asset_type.value})"
                for nb in _collect_neighborhood(asset.asset_id, adj, rev_adj, by_id, max_depth=1)
                if nb.asset_type in (AssetType.API, AssetType.TOOL, AssetType.MCP)
                and _UPSTREAM_TAINT_CHANNEL_RE.search(_asset_text(nb))
                and not (nb.asset_type == AssetType.API and ("knowledge_fs" in (nb.source_file or "").lower() or "knowledge-fs" in nb.name.lower()))
            ]
            if not upstream_vecs:
                continue
            tier1_untrusted = [u for u in upstream_vecs if not _TIER2_SEMI_TRUSTED_RE.search(u)][:5]
            tier2_semi = [u for u in upstream_vecs if _TIER2_SEMI_TRUSTED_RE.search(u)][:5]
            tier3_tainted = [f"{asset.name} ({asset.asset_type.value})"]

        # Map inline mixed variables (e.g. {{#context#}}, {retrieved_context}, {email_body}) into tier boxes if empty
        if mixing_evidence:
            mix_blob = " ".join(mixing_evidence).lower()
            if not tier1_untrusted and _TIER1_UNTRUSTED_RE.search(mix_blob):
                tier1_untrusted.append("inline prompt variable (untrusted input)")
            if not tier2_semi and _TIER2_SEMI_TRUSTED_RE.search(mix_blob):
                tier2_semi.append("inline prompt variable (semi-trusted input)")
            if not tier3_tainted:
                tok_m = re.search(
                    r"(\{\{?#?[a-z0-9_.]*(?:context|retrieved|rag|memory|doc|chunk|knowledge|dataset)[a-z0-9_.]*#?\}\}?)",
                    mix_blob,
                    re.IGNORECASE,
                )
                if tok_m:
                    tier3_tainted.append(f"{tok_m.group(1)} (RAG / retrieved context)")
                elif _TIER3_TRUSTED_STORE_RE.search(mix_blob):
                    tier3_tainted.append("inline RAG/DB variable (tainted store)")

        distinct_tiers = int(bool(tier1_untrusted)) + int(bool(tier2_semi)) + int(bool(tier3_tainted))
        if not mixing_evidence and not distinct_tiers:
            continue

        if provenance_protected:
            finding_type = "PROVENANCE_ISOLATED"
            severity = "low"
            score = 20
            mitigation = (
                "Provenance boundary tags detected. Periodically red-team against adaptive delimiter-spoofing payloads."
            )
        elif mixing_evidence and (distinct_tiers >= 2 or (asset.asset_type == AssetType.AGENT and (tier1_untrusted or tier2_semi or tier3_tainted))):
            finding_type = "TRUST_BOUNDARY_COLLAPSE"
            severity = "critical"
            score = 88
            mitigation = (
                "Separate System Instructions from Tier 1-3 external data using structural provenance envelopes "
                "(<untrusted_data source='...'>), distinct role channels, and pre-injection sanitization."
            )
        elif mixing_evidence or (asset.asset_type == AssetType.PROMPT and (tier1_untrusted or tier2_semi)):
            finding_type = "UNFENCED_PROMPT_MIXING"
            severity = "high"
            score = 74
            mitigation = (
                "Replace raw prompt interpolation/concatenation with provenance-labeled data blocks and enforce "
                "strip-and-escape rules before mixing retrieved/external text into prompts."
            )
        elif tier3_tainted and (tier1_untrusted or tier2_semi or asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET)):
            finding_type = "TRUSTED_SURFACE_TAINT"
            severity = "high"
            score = 68
            mitigation = (
                "Quarantine upstream public inputs (tickets/forms/web scrapes/PRs) before indexing into RAG/DB; "
                "tag ingested chunks with origin trust_tier so downstream agents treat them as untrusted data."
            )
        elif asset.asset_type == AssetType.AGENT and (tier1_untrusted or tier2_semi):
            finding_type = "UNFENCED_PROMPT_MIXING"
            severity = "high"
            score = 65
            mitigation = (
                "Wrap retrieved Tier 1/Tier 2 inputs passed into agent context with explicit provenance delimiters "
                "instead of mixing raw tool/web outputs directly into prompt history."
            )
        else:
            continue

        if asset.asset_id in seen_anchors:
            continue
        seen_anchors.add(asset.asset_id)

        findings.append({
            "anchor_id": asset.asset_id,
            "anchor_name": asset.name,
            "anchor_type": asset.asset_type.value,
            "source_file": asset.source_file,
            "line_number": asset.line_number,
            "finding_type": finding_type,
            "severity": severity,
            "risk_score": score,
            "provenance_protected": provenance_protected,
            "tiers": {
                "tier1_untrusted": tier1_untrusted[:5],
                "tier2_semi_trusted": tier2_semi[:5],
                "tier3_trusted_tainted": tier3_tainted[:5],
            },
            "mixing_evidence": mixing_evidence[:4],
            "mitigation": mitigation,
        })

    findings.sort(key=lambda f: (-f["risk_score"], f["anchor_name"]))
    return findings


def analyze_repo_prompt_and_tool_composition(
    report: InventoryReport,
    adj: Dict[str, List[Tuple[str, str]]],
    rev_adj: Dict[str, List[Tuple[str, str]]],
    by_id: Dict[str, Asset],
) -> List[Dict[str, Any]]:
    """
    V1 Discovery Feature #4: Repo Prompt & Tool Composition Audit.
    Surfaces poisoned repo prompt/rule files, hidden directives or invisible Unicode in tool
    descriptions, dangerous tool-composition chains (reader + shell/egress), and fine-tuning loss oracles.
    """
    all_assets = report.all_assets()
    findings: List[Dict[str, Any]] = []
    seen_keys: Set[str] = set()

    def _is_test_src(src: str) -> bool:
        low = (src or "").replace("\\", "/").lower()
        return any(tok in low for tok in ("/tests/", "/test/", "stress-test", "benchmark", "mock_"))

    # 1. Poisoned Repo Prompts, Poisoned Tool Descriptions, and Fine-Tuning Loss Oracles
    for asset in all_assets:
        if _is_test_src(asset.source_file):
            continue
        meta = asset.metadata or {}
        poison_sigs: List[str] = list(meta.get("poison_signals") or [])
        stealth_chars: List[str] = list(meta.get("stealth_chars") or [])
        oracle_sigs: List[str] = list(meta.get("finetune_oracle_signals") or [])

        if poison_sigs:
            is_tool = asset.asset_type in (AssetType.TOOL, AssetType.MCP) or meta.get("poison_category") == "tool_description"
            finding_type = "TOOL_DESCRIPTION_POISONING" if is_tool else "REPO_PROMPT_POISONING"
            score = 92 if is_tool else 94
            mitigation = (
                "Remove poisoned instructions / invisible Unicode from tool schema, sign & pin tool manifests, and diff descriptions in CI."
                if is_tool else
                "Quarantine compromised repo prompt/rule file, strip hidden comments & tag-block Unicode, and enforce PR review on prompt/instruction files."
            )
            key = f"{finding_type}:{asset.asset_id}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append({
                    "anchor_id": asset.asset_id,
                    "anchor_name": asset.name,
                    "anchor_type": asset.asset_type.value,
                    "source_file": asset.source_file,
                    "line_number": asset.line_number,
                    "finding_type": finding_type,
                    "severity": "critical",
                    "risk_score": score,
                    "evidence": poison_sigs[:6],
                    "stealth_chars": stealth_chars,
                    "composed_readers": [],
                    "composed_executors": [],
                    "mitigation": mitigation,
                })

        if oracle_sigs:
            key = f"FINETUNE_ORACLE_EXPOSURE:{asset.asset_id}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append({
                    "anchor_id": asset.asset_id,
                    "anchor_name": asset.name,
                    "anchor_type": asset.asset_type.value,
                    "source_file": asset.source_file,
                    "line_number": asset.line_number,
                    "finding_type": "FINETUNE_ORACLE_EXPOSURE",
                    "severity": "high",
                    "risk_score": 72,
                    "evidence": oracle_sigs[:5],
                    "stealth_chars": [],
                    "composed_readers": [],
                    "composed_executors": [],
                    "mitigation": "Disable per-example loss outputs on external fine-tuning APIs (return coarse step loss only) and restrict to authenticated admins.",
                })

    # 2. Dangerous Tool Composition (Reader + Shell/Egress Tool Chaining) per Agent or Service Bundle
    agents = [a for a in all_assets if a.asset_type == AssetType.AGENT and not _is_test_src(a.source_file)]
    for ag in agents:
        nb_list = _collect_neighborhood(ag.asset_id, adj, rev_adj, by_id, max_depth=2)
        readers: List[str] = []
        executors: List[str] = []
        has_hitl = bool(_HITL_GATE_RE.search(_asset_text(ag)))
        for nb in nb_list:
            nb_txt = _asset_text(nb)
            if _HITL_GATE_RE.search(nb_txt):
                has_hitl = True
            lbl = f"{nb.name} ({nb.asset_type.value})"
            if nb.asset_type in (AssetType.TOOL, AssetType.KNOWLEDGE_BASE, AssetType.DATASET) and _COMP_READER_RE.search(nb_txt):
                if lbl not in readers:
                    readers.append(lbl)
            if nb.asset_type in (AssetType.TOOL, AssetType.MCP) and _COMP_EGRESS_EXEC_RE.search(nb_txt):
                if lbl not in executors:
                    executors.append(lbl)
        if readers and executors and not has_hitl:
            has_tool_reader = any("(tool)" in r for r in readers)
            score = 84 if has_tool_reader else 78
            key = f"DANGEROUS_TOOL_COMPOSITION:{ag.asset_id}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append({
                    "anchor_id": ag.asset_id,
                    "anchor_name": ag.name,
                    "anchor_type": ag.asset_type.value,
                    "source_file": ag.source_file,
                    "line_number": ag.line_number,
                    "finding_type": "DANGEROUS_TOOL_COMPOSITION",
                    "severity": "critical" if score >= 75 else "high",
                    "risk_score": score,
                    "evidence": [f"Reader + Execution/Egress tool composition inside {ag.name} without HITL gate"],
                    "stealth_chars": [],
                    "composed_readers": readers[:5],
                    "composed_executors": executors[:5],
                    "mitigation": "Split read/write tool permissions across separate least-privilege tool tokens and add deterministic HITL confirmation before shell/egress composition.",
                })

    # Also detect service-root tool bundles without an explicit Agent anchor (e.g. dify-agent shell + config reader)
    tools_by_svc: Dict[str, List[Asset]] = {}
    for a in all_assets:
        if a.asset_type not in (AssetType.TOOL, AssetType.MCP) or _is_test_src(a.source_file):
            continue
        norm = (a.source_file or "").replace("\\", "/").lstrip("./")
        svc = norm.split("/", 1)[0] if "/" in norm else "root"
        tools_by_svc.setdefault(svc, []).append(a)

    for svc, tlist in tools_by_svc.items():
        # Skip if an agent already lives under this exact service root
        if any(((ag.source_file or "").replace("\\", "/").lstrip("./").split("/", 1)[0] if "/" in (ag.source_file or "") else "root") == svc for ag in agents):
            continue
        readers = []
        executors = []
        anchor_tool = None
        for tl in tlist:
            t_txt = _asset_text(tl)
            lbl = f"{tl.name} ({tl.asset_type.value})"
            if _COMP_READER_RE.search(t_txt):
                if lbl not in readers:
                    readers.append(lbl)
            if _COMP_EGRESS_EXEC_RE.search(t_txt):
                if lbl not in executors:
                    executors.append(lbl)
                anchor_tool = anchor_tool or tl
        if readers and executors and anchor_tool:
            key = f"DANGEROUS_TOOL_COMPOSITION:svc:{svc}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append({
                    "anchor_id": anchor_tool.asset_id,
                    "anchor_name": f"{svc} (tool bundle)",
                    "anchor_type": "tool",
                    "source_file": anchor_tool.source_file,
                    "line_number": anchor_tool.line_number,
                    "finding_type": "DANGEROUS_TOOL_COMPOSITION",
                    "severity": "critical",
                    "risk_score": 82,
                    "evidence": [f"Co-located reader + shell/egress tools in '{svc}' runtime"],
                    "stealth_chars": [],
                    "composed_readers": readers[:5],
                    "composed_executors": executors[:5],
                    "mitigation": "Isolate filesystem/config reader tools from shell/network execution tools and require explicit approval per composed chain.",
                })

    findings.sort(key=lambda f: (-f["risk_score"], f["anchor_name"]))
    return findings


def analyze_context_tags_and_bom_versioning(
    report: InventoryReport,
    adj: Dict[str, List[Tuple[str, str]]],
    rev_adj: Dict[str, List[Tuple[str, str]]],
    by_id: Dict[str, Asset],
    trifecta_by_anchor: Dict[str, Dict[str, Any]],
    mcp_by_anchor: Dict[str, Dict[str, Any]],
    trust_by_anchor: Dict[str, Dict[str, Any]],
    repo_tool_by_anchor: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Tag every AI asset with structured operational context tags (Public-Facing,
    Privilege-Elevated, PII/RAG-Connected, Agentic-Tooling, Third-Party-Model,
    Shadow-AI, Workspace-Internal) and score AI-BOM supply-chain pinning risk.
    """
    public_ep_kws = ("chat", "completion", "workflow", "agent", "webhook", "v1/", "public", "ingress")
    third_party_model_kws = ("openai", "anthropic", "gemini", "claude", "cohere", "mistral", "groq", "bedrock", "openrouter", "litellm", "gpt-", "o1", "o3")
    agentic_kws = ("langgraph", "langchain", "crewai", "autogen", "mcp", "agent")
    vdb_kws = ("vdb", "qdrant", "weaviate", "milvus", "chroma", "faiss", "pinecone", "pgvector")

    tags_by_id: Dict[str, Set[str]] = {}
    all_assets = report.all_assets()

    # Pass 1: intrinsic + direct structural tags per asset
    for asset in all_assets:
        aid = asset.asset_id
        tags: Set[str] = set()
        name_l = asset.name.lower()
        ctx_l = (asset.context or "").lower()
        src_l = (asset.source_file or "").lower()

        if asset.ownership == "shadow" or asset.metadata.get("shadow_ai"):
            tags.add("Shadow-AI")

        if asset.metadata.get("is_internal") or name_l.startswith(("dify-", "@dify/")):
            tags.add("Workspace-Internal")

        if asset.asset_type == AssetType.MODEL or any(k in name_l for k in third_party_model_kws):
            if not asset.metadata.get("local_only"):
                tags.add("Third-Party-Model")

        if asset.asset_type in (AssetType.AGENT, AssetType.TOOL, AssetType.MCP) or any(k in name_l for k in agentic_kws):
            tags.add("Agentic-Tooling")

        # Public-Facing indicators
        tf = trifecta_by_anchor.get(aid)
        mf = mcp_by_anchor.get(aid)
        ttf = trust_by_anchor.get(aid)
        rf = repo_tool_by_anchor.get(aid)

        if asset.asset_type == AssetType.API and any(ep in name_l for ep in public_ep_kws):
            tags.add("Public-Facing")
        elif asset.metadata.get("trust_tier") == "tier1_untrusted":
            tags.add("Public-Facing")
        elif tf and (tf.get("legs") or {}).get("A_untrusted_input"):
            tags.add("Public-Facing")
        elif mf and (mf.get("public_channels") or []):
            tags.add("Public-Facing")

        # Privilege-Elevated indicators
        if asset.asset_type == AssetType.TOOL and any(k in name_l or k in ctx_l for k in DANGEROUS_TOOL_KEYWORDS):
            tags.add("Privilege-Elevated")
        elif asset.asset_type == AssetType.MCP and (
            (mf and mf.get("finding_type") in ("CONFUSED_DEPUTY", "ELEVATED_MCP_PRIVILEGE", "HARDCODED_MCP_CREDENTIAL"))
            or "stdio" in ctx_l or "npx" in ctx_l or "uvx" in ctx_l
        ):
            tags.add("Privilege-Elevated")
        elif tf and (tf.get("legs") or {}).get("C_egress_or_state_change"):
            tags.add("Privilege-Elevated")
        elif rf and rf.get("finding_type") == "DANGEROUS_TOOL_COMPOSITION":
            tags.add("Privilege-Elevated")

        # PII / RAG-Connected indicators
        if asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
            tags.add("PII/RAG-Connected")
        elif tf and (tf.get("legs") or {}).get("B_private_data"):
            tags.add("PII/RAG-Connected")
        elif ttf and (ttf.get("tiers") or {}).get("tier3_trusted_tainted"):
            tags.add("PII/RAG-Connected")
        elif any(k in name_l or k in src_l for k in ("rag", "vector", "knowledge", "pii", "memory", "dataset")):
            tags.add("PII/RAG-Connected")

        tags_by_id[aid] = tags

    # Pass 2: 1-hop graph context propagation (Public-Facing & PII/RAG neighbors)
    propagated_public: Set[str] = set()
    propagated_rag: Set[str] = set()
    for asset in all_assets:
        aid = asset.asset_id
        for nb_id, _ in adj.get(aid, []) + rev_adj.get(aid, []):
            nb_tags = tags_by_id.get(nb_id, set())
            if "Public-Facing" in nb_tags and asset.asset_type in (AssetType.AGENT, AssetType.MODEL, AssetType.TOOL, AssetType.MCP, AssetType.KNOWLEDGE_BASE):
                propagated_public.add(aid)
            if "PII/RAG-Connected" in nb_tags and asset.asset_type in (AssetType.AGENT, AssetType.MODEL, AssetType.PROMPT):
                propagated_rag.add(aid)

    for aid in propagated_public:
        tags_by_id[aid].add("Public-Facing")
    for aid in propagated_rag:
        tags_by_id[aid].add("PII/RAG-Connected")

    # Save sorted tags + blast radius tier onto Asset metadata, and index dir context
    dir_context: Dict[str, Set[str]] = {}
    bom_asset_tags: Dict[Tuple[str, str], Set[str]] = {}
    context_propagate_whitelist = {"Public-Facing", "Privilege-Elevated", "PII/RAG-Connected", "Agentic-Tooling"}

    for asset in all_assets:
        stags = sorted(tags_by_id.get(asset.asset_id, set()))
        asset.metadata["context_tags"] = stags
        if "Public-Facing" in stags and ("Privilege-Elevated" in stags or "PII/RAG-Connected" in stags):
            asset.metadata["blast_radius_tier"] = "critical-context"
        elif "Privilege-Elevated" in stags or "PII/RAG-Connected" in stags:
            asset.metadata["blast_radius_tier"] = "elevated-context"
        else:
            asset.metadata["blast_radius_tier"] = "standard-context"

        norm_src = (asset.source_file or "").replace("\\", "/")
        top_dir = norm_src.split("/", 1)[0] if "/" in norm_src else ""
        parent_dir = norm_src.rsplit("/", 1)[0] if "/" in norm_src else ""
        for dk in (parent_dir, top_dir):
            dir_context.setdefault(dk, set()).update(t for t in stags if t in context_propagate_whitelist)
        if asset.metadata.get("detection_method") == "ai_bom":
            bom_asset_tags[(asset.name.lower(), asset.source_file)] = set(stags)

    # Enrich AI-BOM entries with context tags + pinning risk governance
    bom_risk_findings: List[Dict[str, Any]] = []
    seen_bom_findings: Set[Tuple[str, str, str]] = set()

    for bom in report.bom_items:
        pkg = (bom.get("package") or "").lower()
        pin_status = bom.get("pin_status") or "floating"
        is_internal = bool(bom.get("is_internal")) or pin_status == "workspace"
        src_file = bom.get("source_file") or ""
        norm_src = src_file.replace("\\", "/")
        manifest_dir = norm_src.rsplit("/", 1)[0] if "/" in norm_src else ""
        top_dir = norm_src.split("/", 1)[0] if "/" in norm_src else ""

        tags: Set[str] = set(bom_asset_tags.get((pkg, src_file), set()))
        if manifest_dir in dir_context:
            tags.update(dir_context[manifest_dir])
        elif top_dir and top_dir in dir_context:
            tags.update(dir_context[top_dir])

        if is_internal:
            tags.add("Workspace-Internal")
        if "mcp" in pkg or "modelcontextprotocol" in pkg:
            tags.add("MCP-Runtime")
            tags.add("Agentic-Tooling")
        if any(k in pkg for k in vdb_kws):
            tags.add("Vector-Store")
            tags.add("PII/RAG-Connected")
        if any(k in pkg for k in ("openai", "anthropic", "cohere", "mistral", "litellm", "google-genai", "google-generativeai")):
            tags.add("Third-Party-Model")

        sorted_tags = sorted(tags)
        bom["context_tags"] = sorted_tags

        is_high_impact_pkg = (
            any(t in tags for t in ("Public-Facing", "Privilege-Elevated", "Agentic-Tooling", "MCP-Runtime"))
            or any(k in pkg for k in ("mcp", "langchain", "langgraph", "openai", "anthropic", "llama", "transformers"))
        )

        if is_internal:
            score = 15
            level = "low"
        elif pin_status == "floating":
            if ("Privilege-Elevated" in tags and "Public-Facing" in tags) or "mcp" in pkg:
                score = 85
            elif is_high_impact_pkg:
                score = 75
            else:
                score = 60
            level = "critical" if score >= 75 else "high"
        elif pin_status == "range_pinned":
            if "Privilege-Elevated" in tags or "Public-Facing" in tags or "mcp" in pkg:
                score = 60
                level = "high"
            else:
                score = 40
                level = "medium"
        elif pin_status == "lock_verified":
            score = 25 if ("Privilege-Elevated" in tags and "Public-Facing" in tags) else 18
            level = "medium" if score >= 25 else "low"
        else:
            score = 15
            level = "low"

        bom["risk_score"] = score
        bom["risk_level"] = level

        if not is_internal and (pin_status == "floating" or (pin_status == "range_pinned" and score >= 50)):
            fkey = (pkg, pin_status, src_file)
            if fkey not in seen_bom_findings:
                seen_bom_findings.add(fkey)
                ftype = "UNPINNED_AI_BOM_PACKAGE" if pin_status == "floating" else "WIDE_RANGE_AI_BOM_PACKAGE"
                bom_risk_findings.append({
                    "finding_type": ftype,
                    "package": bom.get("package"),
                    "label": bom.get("label"),
                    "version": bom.get("version") or "unpinned",
                    "resolved_version": bom.get("resolved_version") or "",
                    "pin_status": pin_status,
                    "source_file": src_file,
                    "severity": level,
                    "risk_score": score,
                    "context_tags": sorted_tags,
                    "mitigation": (
                        "Pin exact dependency versions (==X.Y.Z or lockfile hash verification) and verify upstream release integrity before deployment."
                        if pin_status == "floating"
                        else "Tighten upper-bound range constraints and enforce lockfile verification (uv.lock / pnpm-lock.yaml) in CI for exposed AI components."
                    ),
                })

    bom_risk_findings.sort(key=lambda f: (-f["risk_score"], f["package"]))
    return bom_risk_findings


def analyze_risks_and_paths(report: InventoryReport) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Stage 3.4-3.5 & Stage 4.1-4.2:
    Score asset risks (exposure, permissions, shadow AI, secrets) and compute
    blast-radius attack paths across the dependency graph.
    """
    all_assets = report.all_assets()
    by_id: Dict[str, Asset] = {a.asset_id: a for a in all_assets}

    # Build adjacency map (directed: source -> targets) and reverse adjacency
    adj: Dict[str, List[Tuple[str, str]]] = {}
    rev_adj: Dict[str, List[Tuple[str, str]]] = {}
    in_degree: Dict[str, int] = {}
    for rel in report.relationships:
        s_id = rel.source_asset.asset_id
        t_id = rel.target_asset.asset_id
        adj.setdefault(s_id, []).append((t_id, rel.relationship_type))
        rev_adj.setdefault(t_id, []).append((s_id, rel.relationship_type))
        in_degree[t_id] = in_degree.get(t_id, 0) + 1

    trifecta_findings = analyze_lethal_trifecta(report, adj, rev_adj, by_id)
    trifecta_by_anchor = {tf["anchor_id"]: tf for tf in trifecta_findings}

    mcp_audit_findings = analyze_mcp_confused_deputy(report, adj, rev_adj, by_id)
    mcp_by_anchor = {mf["anchor_id"]: mf for mf in mcp_audit_findings}

    trust_tier_findings = analyze_trust_tiers_and_mixing(report, adj, rev_adj, by_id)
    trust_by_anchor = {ttf["anchor_id"]: ttf for ttf in trust_tier_findings}

    repo_tool_audit_findings = analyze_repo_prompt_and_tool_composition(report, adj, rev_adj, by_id)
    repo_tool_by_anchor = {rf["anchor_id"]: rf for rf in repo_tool_audit_findings}

    bom_risk_findings = analyze_context_tags_and_bom_versioning(
        report, adj, rev_adj, by_id, trifecta_by_anchor, mcp_by_anchor, trust_by_anchor, repo_tool_by_anchor
    )
    bom_risk_by_key = {(bf["package"].lower(), bf["source_file"]): bf for bf in bom_risk_findings}

    risk_findings: List[Dict[str, Any]] = []

    for asset in all_assets:
        score = 10
        reasons: List[str] = []
        name_l = asset.name.lower()
        ctx_l = (asset.context or "").lower()
        src_l = (asset.source_file or "").lower()

        # 1. Hardcoded secret or credential indicator
        if any(k in ctx_l for k in ("sk-", "aiza", "akia", "secret=", "api_key=", "token=")) and "${" not in ctx_l and "os.getenv" not in ctx_l and "os.environ" not in ctx_l:
            score += 45
            reasons.append("Potential hardcoded credential or secret near AI asset")

        # 2. Dangerous tool / excessive agency
        if asset.asset_type == AssetType.TOOL:
            if any(k in name_l or k in ctx_l for k in DANGEROUS_TOOL_KEYWORDS):
                score += 40
                reasons.append("High-privilege tool capability (code execution, shell, SQL, or outbound HTTP)")
            else:
                score += 15
                reasons.append("Agent-callable tool increases action surface")

        # 3. MCP exposure
        if asset.asset_type == AssetType.MCP:
            score += 35
            reasons.append("MCP server/tool integration requires attestation and per-tool authorization")
            if "stdio" in ctx_l or "npx" in ctx_l or "uvx" in ctx_l:
                score += 15
                reasons.append("Local command-spawning MCP transport (supply-chain & command risk)")

        # 4. Public / unauthenticated API or external endpoint
        if asset.asset_type == AssetType.API:
            if any(ind in name_l for ind in EXTERNAL_API_INDICATORS):
                score += 25
                reasons.append("External outbound API / egress channel")
            if any(ep in name_l for ep in ("chat", "completion", "workflow", "agent", "webhook", "v1/")):
                score += 25
                reasons.append("Exposed AI application/agent API endpoint (prompt injection entry point)")

        # 5. System prompt exposure / embedded data
        if asset.asset_type == AssetType.PROMPT:
            if any(k in ctx_l for k in SENSITIVE_DATA_KEYWORDS):
                score += 30
                reasons.append("Prompt template references sensitive data or internal instructions")

        # 6. Knowledge base / Dataset sensitivity
        if asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
            if any(k in name_l or k in src_l or k in ctx_l for k in SENSITIVE_DATA_KEYWORDS):
                score += 25
                reasons.append("Sensitive or RAG knowledge source susceptible to indirect prompt injection / leakage")

        # 7. Shadow AI / unknown ownership
        if asset.ownership == "shadow" or asset.metadata.get("shadow_ai"):
            asset.ownership = "shadow"
            score += 25
            reasons.append("Shadow AI / unverified third-party model or undocumented integration")

        # 8. High connectivity / blast radius multiplier
        out_count = len(adj.get(asset.asset_id, []))
        if out_count >= 3:
            score += 15
            reasons.append(f"Hub component connected to {out_count} downstream assets")

        # 9. Lethal Trifecta / Rule-of-Two structural exposure
        tf = trifecta_by_anchor.get(asset.asset_id)
        if tf:
            asset.metadata["rule_of_two_status"] = tf["rule_status"]
            if tf["rule_status"] == "VIOLATION_ABC":
                score = max(score + 30, 85)
                reasons.append("Lethal Trifecta [A+B+C]: Untrusted input + Private data + Egress/State-change without HITL gate")
            elif tf["rule_status"] in ("RESIDUAL_RISK_AB", "RESIDUAL_RISK_AC"):
                score = max(score + 15, 55)
                reasons.append(f"Rule-of-Two residual risk ({tf['rule_status']}): requires scoped least-privilege controls")

        # 10. Confused-Deputy & MCP Key / Supply-Chain Audit
        mf = mcp_by_anchor.get(asset.asset_id)
        if mf:
            asset.metadata["mcp_audit_type"] = mf["finding_type"]
            score = max(score, mf["risk_score"])
            if mf["finding_type"] == "CONFUSED_DEPUTY":
                reasons.append(f"Confused-Deputy exposure: elevated credentials ({', '.join(mf['privilege_signals'][:3])}) reachable from public input channels")
            elif mf["finding_type"] == "HARDCODED_MCP_CREDENTIAL":
                reasons.append(f"Hardcoded MCP credential literal ({', '.join(mf['hardcoded_secret_keys'][:3])}) in config")
            elif mf["finding_type"] == "UNPINNED_MCP_SUPPLY_CHAIN":
                reasons.append(mf.get("unpinned_reason") or "Unpinned MCP server package or plaintext transport")
            elif mf["finding_type"] == "ELEVATED_MCP_PRIVILEGE":
                reasons.append(f"Elevated MCP/tool privilege ({', '.join(mf['privilege_signals'][:3])}) violates least privilege")

        # 11. Source Trust-Tier & Prompt Mixing
        ttf = trust_by_anchor.get(asset.asset_id)
        if ttf:
            asset.metadata["trust_tier_status"] = ttf["finding_type"]
            if ttf["finding_type"] != "PROVENANCE_ISOLATED":
                score = max(score, ttf["risk_score"])
            if ttf["finding_type"] == "TRUST_BOUNDARY_COLLAPSE":
                reasons.append("Trust-boundary collapse: mixed Untrusted/Semi-Trusted/Tainted inputs interpolated into prompt without provenance tags")
            elif ttf["finding_type"] == "UNFENCED_PROMPT_MIXING":
                reasons.append("Unfenced prompt mixing: raw variable/external content concatenated into instruction stream")
            elif ttf["finding_type"] == "TRUSTED_SURFACE_TAINT":
                reasons.append("Trusted-surface upstream taint: RAG/DB asset receives unvetted external/ticket/form inputs")

        # 12. Repo Prompt & Tool Composition Audit
        rf = repo_tool_by_anchor.get(asset.asset_id)
        if rf:
            asset.metadata["repo_tool_audit_type"] = rf["finding_type"]
            score = max(score, rf["risk_score"])
            if rf["finding_type"] == "REPO_PROMPT_POISONING":
                reasons.append("Supply-chain repo prompt poisoning: malicious directive or invisible Unicode detected in prompt/rule file")
            elif rf["finding_type"] == "TOOL_DESCRIPTION_POISONING":
                reasons.append("Tool description poisoning: hidden imperative directive or stealth Unicode in tool/MCP schema")
            elif rf["finding_type"] == "DANGEROUS_TOOL_COMPOSITION":
                reasons.append("Dangerous tool composition: sensitive reader chained with shell/egress tool without HITL gate")
            elif rf["finding_type"] == "FINETUNE_ORACLE_EXPOSURE":
                reasons.append("Fine-tuning gradient oracle exposure: per-example/raw training loss exposed")

        # 13. AI-BOM Pinning & Supply-Chain Integrity
        bf = bom_risk_by_key.get((asset.name.lower(), asset.source_file))
        if bf:
            score = max(score, bf["risk_score"])
            if bf["finding_type"] == "UNPINNED_AI_BOM_PACKAGE":
                reasons.append(f"Unpinned/floating external AI-BOM package ({bf['package']}@{bf['version']}) without exact or lockfile pin")
            else:
                reasons.append(f"Wide version range on exposed AI-BOM package ({bf['package']}@{bf['version']}) without lockfile verification")

        # 14. Operational Context Amplification note
        ctags = set(asset.metadata.get("context_tags") or [])
        if "Public-Facing" in ctags and "Privilege-Elevated" in ctags and score >= 50:
            reasons.append("High blast-radius context: Public-Facing entrypoint reaches Privilege-Elevated capability")

        # Classify severity
        score = min(score, 100)
        if score >= 75:
            level = "critical"
        elif score >= 50:
            level = "high"
        elif score >= 25:
            level = "medium"
        else:
            level = "low"

        asset.risk_score = score
        asset.risk_level = level
        asset.risk_reasons = reasons

        if level in ("critical", "high") or reasons:
            risk_findings.append({
                "asset_id": asset.asset_id,
                "name": asset.name,
                "type": asset.asset_type.value,
                "source_file": asset.source_file,
                "line_number": asset.line_number,
                "risk_level": level,
                "risk_score": score,
                "ownership": asset.ownership,
                "reasons": reasons,
            })

    # Sort risk findings highest score first
    risk_findings.sort(key=lambda r: (-r["risk_score"], r["name"]))

    # Compute Blast-Radius Attack Paths from entrypoints (API / AGENT / MCP)
    attack_paths: List[Dict[str, Any]] = []
    seen_paths: Set[str] = set()
    entry_types = {AssetType.API, AssetType.AGENT, AssetType.MCP}
    high_impact_types = {AssetType.TOOL, AssetType.KNOWLEDGE_BASE, AssetType.DATASET, AssetType.API, AssetType.MCP, AssetType.INFRA}

    for asset in all_assets:
        if asset.asset_type not in entry_types:
            continue
        # BFS up to depth 4 to find reachable assets and critical chains
        queue = deque([(asset.asset_id, [asset.asset_id], [])])
        visited_local: Set[str] = {asset.asset_id}
        reachable_ids: Set[str] = set()

        while queue:
            curr_id, path_ids, edge_labels = queue.popleft()
            if len(path_ids) > 4:
                continue
            for nxt_id, rel_type in adj.get(curr_id, []):
                reachable_ids.add(nxt_id)
                new_path = path_ids + [nxt_id]
                new_edges = edge_labels + [rel_type]
                nxt_asset = by_id.get(nxt_id)
                if nxt_asset and len(new_path) >= 2 and (
                    nxt_asset.asset_type in high_impact_types or nxt_asset.risk_level in ("critical", "high")
                ):
                    sig = "->".join(new_path)
                    if sig not in seen_paths and len(attack_paths) < 50:
                        seen_paths.add(sig)
                        chain_nodes = [by_id[pid] for pid in new_path if pid in by_id]
                        max_score = max((n.risk_score for n in chain_nodes), default=0)
                        sev = "critical" if max_score >= 75 else "high" if max_score >= 50 else "medium"
                        attack_paths.append({
                            "entry": f"{asset.asset_type.value}:{asset.name}",
                            "target": f"{nxt_asset.asset_type.value}:{nxt_asset.name}",
                            "severity": sev,
                            "risk_score": max_score,
                            "hop_count": len(new_path) - 1,
                            "nodes": [
                                {"id": n.asset_id, "name": n.name, "type": n.asset_type.value, "risk_level": n.risk_level}
                                for n in chain_nodes
                            ],
                            "edges": new_edges,
                            "description": " -> ".join(f"{n.name} ({n.asset_type.value})" for n in chain_nodes),
                        })
                if nxt_id not in visited_local and len(new_path) < 4:
                    visited_local.add(nxt_id)
                    queue.append((nxt_id, new_path, new_edges))

        asset.metadata["blast_radius_count"] = len(reachable_ids)

    attack_paths.sort(key=lambda p: (-p["risk_score"], -p["hop_count"]))
    report.risk_findings = risk_findings
    report.attack_paths = attack_paths[:30]
    report.trifecta_findings = trifecta_findings[:30]
    report.mcp_audit_findings = mcp_audit_findings[:30]
    report.trust_tier_findings = trust_tier_findings[:30]
    report.repo_tool_audit_findings = repo_tool_audit_findings[:30]
    report.bom_risk_findings = bom_risk_findings[:30]
    return report.risk_findings, report.attack_paths
