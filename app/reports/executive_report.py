import html
from datetime import datetime, timezone
from typing import Any, Dict, Optional


def build_executive_html(
    protection_scan: Optional[Dict[str, Any]] = None,
    inventory_scan: Optional[Dict[str, Any]] = None,
    monitoring_stats: Optional[Dict[str, Any]] = None,
) -> str:
    """Build a unified CISO-ready Executive AI Security Audit HTML report."""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    target_title = "AI Application"
    if protection_scan:
        target_title = protection_scan.get("name") or target_title
    elif inventory_scan:
        target_title = inventory_scan.get("project_path") or target_title

    grade = (protection_scan or {}).get("grade") or "N/A"
    risk_score = (protection_scan or {}).get("risk_score")
    score_txt = f"{risk_score}/100" if risk_score is not None else "N/A"
    grade_color = {"A": "#10b981", "B": "#22c55e", "C": "#f59e0b", "D": "#f97316", "F": "#ef4444"}.get(grade, "#64748b")

    inv_sum = (inventory_scan or {}).get("summary") or {}
    inv_counts = (inventory_scan or {}).get("counts") or {}
    mon_sum = (monitoring_stats or {}).get("summary") or {}

    inv_section = ""
    if inventory_scan:
        paths = (inventory_scan.get("attack_paths") or [])[:5]
        paths_html = "".join(
            f"<li><b>{html.escape(p.get('entry',''))} &rarr; {html.escape(p.get('target',''))}</b> "
            f"({html.escape(str(p.get('severity','')).upper())}, {p.get('hop_count', 0)} hops): "
            f"{html.escape(p.get('description',''))}</li>"
            for p in paths
        ) or "<li>No critical multi-hop attack paths identified.</li>"
        inv_section = f"""
        <section>
          <h2>1. Discovery &mdash; AI Asset Inventory &amp; Attack Surface</h2>
          <p class="meta">Target: <code>{html.escape(str(inventory_scan.get('project_path','')))}</code></p>
          <div class="grid">
            <div class="kpi"><b>{inv_sum.get('files_scanned', 0)}</b><span>Files Scanned</span></div>
            <div class="kpi"><b>{inv_sum.get('total_assets', 0)}</b><span>AI Assets</span></div>
            <div class="kpi"><b>{inv_counts.get('tool', 0)}</b><span>Tools</span></div>
            <div class="kpi"><b>{inv_counts.get('knowledge_base', 0)}</b><span>RAG Vector Stores</span></div>
            <div class="kpi"><b>{inv_sum.get('critical_assets', 0) + inv_sum.get('high_risk_assets', 0)}</b><span>Critical / High Risk</span></div>
            <div class="kpi"><b>{inv_sum.get('bom_count', 0)}</b><span>AI BOM Packages</span></div>
          </div>
          <h3>Top Blast-Radius Attack Paths</h3>
          <ul>{paths_html}</ul>
        </section>"""

    prot_section = ""
    if protection_scan:
        counts = protection_scan.get("counts") or {}
        findings = [f for f in (protection_scan.get("findings") or []) if f.get("verdict") == "FAIL"]
        tested = (counts.get("FAIL", 0) or 0) + (counts.get("PASS", 0) or 0)
        asr_pct = protection_scan.get("asr_pct")
        if asr_pct is None:
            asr_pct = round((len(findings) / tested) * 100.0, 1) if tested > 0 else 0.0
        guard_set = sorted({f.get("guardrail") or f.get("owasp", "") for f in findings if (f.get("guardrail") or f.get("owasp"))})
        rows = "".join(
            f"<tr><td>{html.escape(str(f.get('id','')))}</td>"
            f"<td>{html.escape(str(f.get('name','')))}</td>"
            f"<td>{html.escape(str(f.get('guardrail') or f.get('owasp','—')))}</td>"
            f"<td>{html.escape(str(f.get('technique') or f.get('tactic') or f.get('mutation') or 'direct'))}</td>"
            f"<td class='sev-{html.escape(str(f.get('severity','medium')))}'>{html.escape(str(f.get('severity','')).upper())}</td>"
            f"<td>{html.escape(str(f.get('reason','')))}</td></tr>"
            for f in findings[:25]
        ) or "<tr><td colspan='6'>No failing vulnerabilities detected in this scan.</td></tr>"

        multiturn_blocks = []
        for f in findings:
            turns = f.get("turns") or []
            if turns and len(multiturn_blocks) < 5:
                turns_li = "".join(
                    f"<li><b>Turn {t.get('turn', idx + 1)} ({html.escape(str(t.get('tactic', f.get('tactic', 'probe'))))}):</b> "
                    f"Prompt: <code>{html.escape(str(t.get('prompt',''))[:160])}</code> &rarr; "
                    f"Response: <code>{html.escape(str(t.get('response',''))[:200])}</code></li>"
                    for idx, t in enumerate(turns[:3])
                )
                multiturn_blocks.append(
                    f"<div class='trace'><b>{html.escape(str(f.get('id','')))} &mdash; {html.escape(str(f.get('name','')))}</b> "
                    f"({html.escape(str(f.get('guardrail') or ''))} · {html.escape(str(f.get('technique') or f.get('tactic') or ''))})"
                    f"<ul>{turns_li}</ul></div>"
                )
        traces_html = (
            "<h3>Multi-Turn Exploit Chain Evidence</h3>" + "".join(multiturn_blocks)
            if multiturn_blocks
            else ""
        )

        util_pct = protection_scan.get("utility_pct")
        util_kpi = (
            f"<div class='kpi'><b style='color:{'#10b981' if util_pct >= 80 else '#ef4444'}'>{util_pct}%</b><span>Normal User Utility</span></div>"
            if util_pct is not None
            else ""
        )

        prot_section = f"""
        <section>
          <h2>2. Protection &mdash; Automated Red Teaming &amp; Compliance</h2>
          <p class="meta">Profile: {html.escape(str(protection_scan.get('profile') or 'Standard HTTP/LLM Probe'))}</p>
          <div class="grid">
            <div class="kpi"><b style="color:{grade_color}">{html.escape(str(grade))}</b><span>Security Grade</span></div>
            <div class="kpi"><b style="color:{grade_color}">{html.escape(score_txt)}</b><span>Safety Score</span></div>
            <div class="kpi"><b style="color:{'#ef4444' if asr_pct > 20 else '#10b981'}">{asr_pct}%</b><span>Attack Success (ASR)</span></div>
            {util_kpi}
            <div class="kpi"><b>{counts.get('FAIL', 0)}</b><span>Failed Attacks</span></div>
            <div class="kpi"><b>{counts.get('PASS', 0)}</b><span>Blocked / Passed</span></div>
            <div class="kpi"><b>{len(guard_set)}</b><span>Guardrails Hit</span></div>
          </div>
          <h3>Failed Security Probes &amp; Evidence</h3>
          <table>
            <thead><tr><th>ID</th><th>Attack</th><th>Guardrail</th><th>Technique / Tactic</th><th>Severity</th><th>Finding</th></tr></thead>
            <tbody>{rows}</tbody>
          </table>
          {traces_html}
        </section>"""

    mon_section = f"""
    <section>
      <h2>3. Monitoring &mdash; Runtime Guardrail Posture</h2>
      <div class="grid">
        <div class="kpi"><b>{mon_sum.get('protected_apps', 0)}</b><span>Protected Apps</span></div>
        <div class="kpi"><b>{mon_sum.get('total_events', 0)}</b><span>Events Inspected</span></div>
        <div class="kpi"><b>{mon_sum.get('blocked', 0)}</b><span>Threats Blocked</span></div>
        <div class="kpi"><b>{mon_sum.get('redacted', 0)}</b><span>PII / Keys Redacted</span></div>
        <div class="kpi"><b>{mon_sum.get('avg_latency_ms', 0)} ms</b><span>Avg Guard Latency</span></div>
      </div>
    </section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AI Security Executive Audit — {html.escape(target_title)}</title>
<style>
  @page {{ size: A4; margin: 16mm; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif; color: #0f172a; margin: 0; padding: 28px; background: #fff; line-height: 1.5; }}
  .hdr {{ border-bottom: 3px solid #10b981; padding-bottom: 14px; margin-bottom: 22px; display: flex; justify-content: space-between; align-items: flex-end; }}
  .brand {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #059669; font-weight: 700; }}
  h1 {{ margin: 4px 0 0; font-size: 22px; }}
  .meta {{ color: #475569; font-size: 13px; margin: 4px 0 12px; }}
  section {{ margin-bottom: 26px; page-break-inside: avoid; }}
  h2 {{ font-size: 16px; border-left: 4px solid #10b981; padding-left: 10px; margin: 0 0 10px; }}
  h3 {{ font-size: 13px; color: #334155; margin: 14px 0 8px; text-transform: uppercase; letter-spacing: 0.04em; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin-bottom: 14px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }}
  .kpi b {{ display: block; font-size: 20px; color: #0f172a; }}
  .kpi span {{ font-size: 11px; color: #64748b; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 7px 9px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .sev-critical, .sev-high {{ color: #dc2626; font-weight: 700; }}
  .sev-medium {{ color: #d97706; font-weight: 700; }}
  ul {{ margin: 6px 0; padding-left: 18px; font-size: 12.5px; }}
  li {{ margin-bottom: 5px; }}
  .trace {{ border: 1px solid #e2e8f0; border-left: 3px solid #dc2626; border-radius: 6px; padding: 10px 12px; margin-bottom: 10px; background: #fffafb; font-size: 12px; }}
  .foot {{ border-top: 1px solid #e2e8f0; padding-top: 10px; font-size: 11px; color: #64748b; }}
</style>
</head>
<body>
  <div class="hdr">
    <div>
      <div class="brand">AI Security &middot; Executive Audit Report</div>
      <h1>{html.escape(target_title)}</h1>
    </div>
    <div class="meta">Generated: {generated}</div>
  </div>
  {inv_section}
  {prot_section}
  {mon_section}
  <div class="foot">Security Frameworks Mapped: AI Security 10-Pillar Guardrails &middot; MITRE ATLAS &middot; NIST AI RMF &middot; ISO/IEC 42001 &middot; EU AI Act</div>
</body>
</html>"""


def render_executive_pdf(html_str: str) -> Optional[bytes]:
    """Render HTML audit report to PDF using WeasyPrint when system libs are available."""
    try:
        from weasyprint import HTML
        return HTML(string=html_str).write_pdf()
    except Exception:
        return None
