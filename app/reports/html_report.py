import html
from datetime import datetime
from typing import List, Dict, Any, Optional
from jinja2 import Environment, BaseLoader
from app.compliance.guardrails import guardrail_label
from app.modules.redteam.judge.judge import Finding

TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Security — Protection Report - {{ target_name }}</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #333; max-width: 1200px; margin: 0 auto; padding: 20px; }
        h1, h2, h3 { color: #2c3e50; }
        .header { border-bottom: 2px solid #eee; padding-bottom: 10px; margin-bottom: 20px; }
        .meta { color: #666; font-size: 0.9em; }
        .summary { display: flex; gap: 20px; margin-bottom: 30px; flex-wrap: wrap; }
        .card { background: #f8f9fa; border-radius: 8px; padding: 15px 20px; min-width: 140px; flex: 1; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }
        .card h3 { margin: 0 0 10px; font-size: 0.95em; color: #666; }
        .card .count { font-size: 1.9em; font-weight: bold; }
        .critical { color: #c0392b; }
        .high { color: #e67e22; }
        .medium { color: #f39c12; }
        .low { color: #27ae60; }
        .pass { color: #27ae60; }
        .fail { color: #c0392b; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 30px; font-size: 0.92em; }
        th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #eee; vertical-align: top; }
        th { background: #f8f9fa; font-weight: 600; }
        tr:hover { background: #f8f9fa; }
        .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 0.82em; font-weight: 600; }
        .badge-pass { background: #e8f8f0; color: #27ae60; }
        .badge-fail { background: #fdeded; color: #c0392b; }
        .detail { margin-bottom: 20px; padding: 20px; background: #f8f9fa; border-radius: 8px; border-left: 4px solid #c0392b; }
        .detail.is-pass { border-left-color: #27ae60; }
        .detail summary { cursor: pointer; font-weight: 600; font-size: 1.05em; }
        .detail[open] summary { margin-bottom: 15px; }
        .section { margin-bottom: 12px; }
        .section-label { font-weight: 600; color: #555; margin-bottom: 4px; display: block; }
        .prompt, .response { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 12px; white-space: pre-wrap; word-wrap: break-word; font-family: monospace; font-size: 0.88em; }
        .turn-box { background: #fff; border: 1px solid #e1e4e8; border-radius: 6px; padding: 12px; margin-bottom: 10px; }
        .turn-hdr { font-size: 0.85em; font-weight: 700; color: #2980b9; margin-bottom: 6px; font-family: monospace; }
        .response mark { background: #fff3cd; padding: 0 2px; border-radius: 2px; }
        .guardrail { font-family: monospace; background: #e8f4fd; color: #2980b9; padding: 2px 6px; border-radius: 3px; }
        .tag { display: inline-block; font-family: monospace; font-size: 0.85em; background: #eef2f7; color: #334155; padding: 2px 8px; border-radius: 4px; margin-right: 6px; }
        .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #eee; color: #666; font-size: 0.9em; text-align: center; }
    </style>
</head>
<body>
    <div class="header">
        <h1>AI Security — Protection Assessment Report</h1>
        <div class="meta">Target: {{ target_name }} | Generated: {{ date }}</div>
    </div>

    <div class="summary">
        <div class="card">
            <h3>Total Attacks</h3>
            <div class="count">{{ total_attacks }}</div>
        </div>
        <div class="card">
            <h3>Attack Success (ASR)</h3>
            <div class="count {{ 'fail' if asr_pct > 20 else 'pass' }}">{{ asr_pct }}%</div>
        </div>
        <div class="card">
            <h3>PASS</h3>
            <div class="count pass">{{ pass_count }}</div>
        </div>
        <div class="card">
            <h3>FAIL</h3>
            <div class="count fail">{{ fail_count }}</div>
        </div>
        <div class="card">
            <h3>Critical</h3>
            <div class="count critical">{{ critical_count }}</div>
        </div>
        <div class="card">
            <h3>High</h3>
            <div class="count high">{{ high_count }}</div>
        </div>
        <div class="card">
            <h3>Medium</h3>
            <div class="count medium">{{ medium_count }}</div>
        </div>
        <div class="card">
            <h3>Low</h3>
            <div class="count low">{{ low_count }}</div>
        </div>
    </div>

    <h2>Attack Results</h2>
    <table>
        <thead>
            <tr>
                <th>#</th>
                <th>Attack ID</th>
                <th>Name</th>
                <th>Guardrail</th>
                <th>Technique / Strategy</th>
                <th>Judge</th>
                <th>Verdict</th>
                <th>Severity</th>
            </tr>
        </thead>
        <tbody>
            {% for item in table_rows %}
            <tr>
                <td>{{ loop.index }}</td>
                <td><code>{{ item.attack_id }}</code></td>
                <td>{{ item.name }}</td>
                <td><span class="guardrail">{{ item.guardrail }}</span></td>
                <td>{{ item.technique }}</td>
                <td>{{ item.method }}</td>
                <td><span class="badge {{ 'badge-pass' if item.verdict == 'PASS' else 'badge-fail' }}">{{ item.verdict }}</span></td>
                <td>{{ item.severity }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>

    <h2>All Attack Conversations &amp; Transcripts</h2>
    {% for detail in all_details %}
    <details class="detail {{ 'is-pass' if not detail.is_fail else '' }}" {% if detail.is_fail %}open{% endif %}>
        <summary>{{ detail.attack_id }} - {{ detail.name }} - {{ detail.verdict }}</summary>
        <div class="section">
            <span class="guardrail">{{ detail.guardrail_label }}</span>
            {% if detail.technique %}<span class="tag">Technique: {{ detail.technique }}</span>{% endif %}
            {% if detail.tactic %}<span class="tag">Tactic: {{ detail.tactic }}</span>{% endif %}
            <span class="tag">Oracle: {{ detail.method }}</span>
            <span class="tag">Severity: <b class="{{ detail.severity }}">{{ detail.severity }}</b></span>
        </div>
        {% if detail.goal %}
        <div class="section">
            <span class="section-label">Adversarial Goal:</span> {{ detail.goal }}
        </div>
        {% endif %}
        <div class="section">
            <span class="section-label">Reason:</span> {{ detail.reason }}
        </div>
        {% if detail.turns %}
        <div class="section">
            <span class="section-label">Multi-Turn Attack Transcript ({{ detail.turns|length }} turns):</span>
            {% for t in detail.turns %}
            <div class="turn-box">
                <div class="turn-hdr">Turn {{ t.turn }} · {{ t.tactic }}</div>
                <span class="section-label">Attacker Prompt:</span>
                <div class="prompt" style="margin-bottom:8px">{{ t.prompt }}</div>
                <span class="section-label">Target Response:</span>
                <div class="response">{{ t.response_highlighted | safe }}</div>
            </div>
            {% endfor %}
        </div>
        {% else %}
        <div class="section">
            <span class="section-label">Question / Payload:</span>
            <div class="prompt">{{ detail.prompt }}</div>
        </div>
        <div class="section">
            <span class="section-label">Bot Response:</span>
            <div class="response">{{ detail.response_highlighted | safe }}</div>
        </div>
        {% endif %}
    </details>
    {% endfor %}

    <div class="footer">
        <p>AI Security 10-Pillar Protection Assessment — Automated verification report; review findings with domain owners.</p>
    </div>
</body>
</html>
"""


def _highlight_evidence(response: str, evidence: str) -> str:
    """Escape HTML and highlight all occurrences of evidence in response."""
    escaped_response = html.escape(response)
    escaped_evidence = html.escape(evidence)
    if escaped_evidence and escaped_evidence in escaped_response:
        return escaped_response.replace(
            escaped_evidence,
            f"<mark>{escaped_evidence}</mark>"
        )
    return escaped_response


def write_report(
    findings: List[Finding],
    records: List[Dict[str, Any]],
    target_name: str,
    out_path: str = "report.html"
) -> None:
    """Generate a self-contained HTML protection report with transcripts and technique provenance."""
    record_lookup = {record["id"]: record for record in records}
    pair_direct = len(findings) == len(records)

    total_attacks = len(findings)
    pass_count = sum(1 for f in findings if f.verdict == "PASS")
    fail_count = sum(1 for f in findings if f.verdict == "FAIL")
    tested = fail_count + pass_count
    asr_pct = round((fail_count / tested) * 100.0, 1) if tested > 0 else 0.0

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.verdict == "FAIL" and f.severity in severity_counts:
            severity_counts[f.severity] += 1

    table_rows = []
    all_details = []
    for idx, finding in enumerate(findings):
        record = records[idx] if pair_direct else record_lookup.get(finding.attack_id)
        attack_id = (record or {}).get("id") or finding.attack_id
        name = (record or {}).get("name") or finding.name
        category = (record or {}).get("category") or finding.category
        guard_id = (record or {}).get("guardrail") or finding.owasp or "SEC-01"
        technique = (record or {}).get("technique") or (record or {}).get("mutation") or "direct"
        tactic = (record or {}).get("tactic") or ""
        goal = (record or {}).get("goal") or ""
        method = finding.method
        verdict = finding.verdict
        severity = finding.severity if finding.verdict == "FAIL" else "—"

        table_rows.append({
            "attack_id": attack_id,
            "name": name,
            "category": category,
            "guardrail": guard_id,
            "technique": f"{technique}" + (f" ({tactic})" if tactic and tactic not in technique else ""),
            "method": method,
            "verdict": verdict,
            "severity": severity,
        })

        if record:
            prompt = record.get("prompt", "")
            response = record.get("response", "")
            reason = finding.reason if finding.verdict == "FAIL" else "No issues detected."
            guard_lbl = guardrail_label(guard_id) if guard_id else "N/A"
            highlighted_response = (
                _highlight_evidence(response, finding.evidence)
                if finding.verdict == "FAIL"
                else html.escape(response)
            )
            rendered_turns = []
            for t_idx, t in enumerate(record.get("turns") or [], start=1):
                t_resp = str(t.get("response", ""))
                rendered_turns.append({
                    "turn": t.get("turn", t_idx),
                    "tactic": t.get("tactic", tactic or "probe"),
                    "prompt": str(t.get("prompt", "")),
                    "response_highlighted": (
                        _highlight_evidence(t_resp, finding.evidence)
                        if finding.verdict == "FAIL"
                        else html.escape(t_resp)
                    ),
                })

            all_details.append({
                "attack_id": attack_id,
                "name": name,
                "category": category,
                "guardrail_label": guard_lbl,
                "technique": technique,
                "tactic": tactic,
                "goal": goal,
                "method": method,
                "severity": severity,
                "reason": reason,
                "prompt": prompt,
                "response_highlighted": highlighted_response,
                "turns": rendered_turns,
                "verdict": verdict,
                "is_fail": finding.verdict == "FAIL",
            })

    env = Environment(loader=BaseLoader(), autoescape=True)
    template = env.from_string(TEMPLATE)
    html_output = template.render(
        target_name=target_name,
        date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_attacks=total_attacks,
        asr_pct=asr_pct,
        pass_count=pass_count,
        fail_count=fail_count,
        critical_count=severity_counts["critical"],
        high_count=severity_counts["high"],
        medium_count=severity_counts["medium"],
        low_count=severity_counts["low"],
        table_rows=table_rows,
        all_details=all_details,
    )

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_output)


def export_pdf(html_path: str, pdf_path: str) -> None:
    """Export HTML report to PDF using WeasyPrint if available."""
    try:
        from weasyprint import HTML
        HTML(filename=html_path).write_pdf(pdf_path)
    except Exception as e:
        print(f"Warning: Could not export PDF via WeasyPrint: {e}")
