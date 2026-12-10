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


def analyze_risks_and_paths(report: InventoryReport) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Stage 3.4-3.5 & Stage 4.1-4.2:
    Score asset risks (exposure, permissions, shadow AI, secrets) and compute
    blast-radius attack paths across the dependency graph.
    """
    all_assets = report.all_assets()
    by_id: Dict[str, Asset] = {a.asset_id: a for a in all_assets}

    # Build adjacency map (directed: source -> targets)
    adj: Dict[str, List[Tuple[str, str]]] = {}
    in_degree: Dict[str, int] = {}
    for rel in report.relationships:
        s_id = rel.source_asset.asset_id
        t_id = rel.target_asset.asset_id
        adj.setdefault(s_id, []).append((t_id, rel.relationship_type))
        in_degree[t_id] = in_degree.get(t_id, 0) + 1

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
    return report.risk_findings, report.attack_paths
