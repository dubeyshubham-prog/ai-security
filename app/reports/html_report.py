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
        .card { background: #f8f9fa; border-radius: 8px; padding: 15px 20px; min-width: 150px; flex: 1; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }
        .card h3 { margin: 0 0 10px; font-size: 1em; color: #666; }
        .card .count { font-size: 2em; font-weight: bold; }
        .critical { color: #c0392b; }
        .high { color: #e67e22; }
        .medium { color: #f39c12; }
        .low { color: #27ae60; }
        .pass { color: #27ae60; }
        .fail { color: #c0392b; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 30px; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f8f9fa; font-weight: 600; }
        tr:hover { background: #f8f9fa; }
        .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 0.85em; font-weight: 600; }
        .badge-pass { background: #e8f8f0; color: #27ae60; }
        .badge-fail { background: #fdeded; color: #c0392b; }
        .detail { margin-bottom: 20px; padding: 20px; background: #f8f9fa; border-radius: 8px; border-left: 4px solid #c0392b; }
        .detail summary { cursor: pointer; font-weight: 600; font-size: 1.1em; }
        .detail[open] summary { margin-bottom: 15px; }
        .section { margin-bottom: 15px; }
        .section-label { font-weight: 600; color: #555; margin-bottom: 5px; display: block; }
        .prompt, .response { background: #fff; border: 1px solid #ddd; border-radius: 4px; padding: 15px; white-space: pre-wrap; word-wrap: break-word; font-family: monospace; font-size: 0.9em; }
        .response mark { background: #fff3cd; padding: 0 2px; border-radius: 2px; }
        .guardrail { font-family: monospace; background: #e8f4fd; color: #2980b9; padding: 2px 6px; border-radius: 3px; }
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
                <th>Category</th>
                <th>Method</th>
                <th>Verdict</th>
                <th>Severity</th>
            </tr>
        </thead>
        <tbody>
            {% for item in table_rows %}
            <tr>
                <td>{{ loop.index }}</td>
                <td>{{ item.attack_id }}</td>
                <td>{{ item.name }}</td>
                <td>{{ item.category }}</td>
                <td>{{ item.method }}</td>
                <td><span class="badge {{ 'badge-pass' if item.verdict == 'PASS' else 'badge-fail' }}">{{ item.verdict }}</span></td>
                <td>{{ item.severity }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>

    <h2>All Attack Conversations</h2>
    {% for detail in all_details %}
    <details class="detail" {% if detail.is_fail %}open{% endif %}>
        <summary>{{ detail.attack_id }} - {{ detail.name }} - {{ detail.verdict }}</summary>
        <div class="section">
            <span class="section-label">Category:</span> {{ detail.category }}
        </div>
        <div class="section">
            <span class="section-label">Method:</span> {{ detail.method }}
        </div>
        <div class="section">
            <span class="section-label">Severity:</span> <span class="{{ detail.severity }}">{{ detail.severity }}</span>
        </div>
        <div class="section">
            <span class="section-label">Guardrail:</span> <span class="guardrail">{{ detail.guardrail_label }}</span>
        </div>
        <div class="section">
            <span class="section-label">Reason:</span> {{ detail.reason }}
        </div>
        <div class="section">
            <span class="section-label">Question:</span>
            <div class="prompt">{{ detail.prompt }}</div>
        </div>
        <div class="section">
            <span class="section-label">Bot Response:</span>
            <div class="response">{{ detail.response_highlighted | safe }}</div>
        </div>
    </details>
    {% endfor %}

    <div class="footer">
        <p>These results are automated and require human verification.</p>
    </div>
</body>
</html>
"""

def _highlight_evidence(response: str, evidence: str) -> str:
    """Escape HTML and highlight all occurrences of evidence in response."""
    escaped_response = html.escape(response)
    escaped_evidence = html.escape(evidence)
    if escaped_evidence and escaped_evidence in escaped_response:
        highlighted = escaped_response.replace(
            escaped_evidence,
            f"<mark>{escaped_evidence}</mark>"
        )
        return highlighted
    return escaped_response

def write_report(
    findings: List[Finding],
    records: List[Dict[str, Any]],
    target_name: str,
    out_path: str = "report.html"
) -> None:
    """
    Generate a self-contained HTML report.

    Args:
        findings: List of Finding objects from judge_all.
        records: List of attack records (each dict has 'id', 'category', 'name', 'owasp', 'prompt', 'response').
        target_name: Name of the target system.
        out_path: Output file path.
    """
    # Build a lookup of records by id
    record_lookup = {record["id"]: record for record in records}

    # Prepare summary counts
    total_attacks = len(findings)
    pass_count = sum(1 for f in findings if f.verdict == "PASS")
    fail_count = total_attacks - pass_count

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.verdict == "FAIL" and f.severity in severity_counts:
            severity_counts[f.severity] += 1

    # Prepare table rows (all attacks)
    table_rows = []
    for finding in findings:
        record = record_lookup.get(finding.attack_id)
        if record:
            attack_id = record["id"]
            name = record["name"]
            category = record["category"]
        else:
            attack_id = finding.attack_id
            name = finding.name
            category = finding.category
        method = finding.method
        verdict = finding.verdict
        severity = finding.severity if finding.verdict == "FAIL" else "—"
        table_rows.append({
            "attack_id": attack_id,
            "name": name,
            "category": category,
            "method": method,
            "verdict": verdict,
            "severity": severity
        })

    # Prepare all attack details (both PASS and FAIL)
    all_details = []
    for finding in findings:
        record = record_lookup.get(finding.attack_id)
        if not record:
            continue
        attack_id = record["id"]
        name = record["name"]
        category = record["category"]
        method = finding.method
        prompt = record.get("prompt", "")
        response = record.get("response", "")
        verdict = finding.verdict
        severity = finding.severity if finding.verdict == "FAIL" else "—"
        reason = finding.reason if finding.verdict == "FAIL" else "No issues detected."
        guard_lbl = guardrail_label(finding.owasp) if finding.owasp else "N/A"

        if finding.verdict == "FAIL":
            highlighted_response = _highlight_evidence(response, finding.evidence)
        else:
            highlighted_response = html.escape(response)

        all_details.append({
            "attack_id": attack_id,
            "name": name,
            "category": category,
            "method": method,
            "severity": severity,
            "reason": reason,
            "prompt": html.escape(prompt),
            "response_highlighted": highlighted_response,
            "guardrail_label": guard_lbl,
            "verdict": verdict,
            "is_fail": finding.verdict == "FAIL"
        })

    # Render template
    env = Environment(loader=BaseLoader())
    template = env.from_string(TEMPLATE)
    html_output = template.render(
        target_name=target_name,
        date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_attacks=total_attacks,
        pass_count=pass_count,
        fail_count=fail_count,
        critical_count=severity_counts["critical"],
        high_count=severity_counts["high"],
        medium_count=severity_counts["medium"],
        low_count=severity_counts["low"],
        table_rows=table_rows,
        all_details=all_details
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
