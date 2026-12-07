import argparse
import sys
from pathlib import Path

from app.targets.loader import load_target
from app.connectors.rest import RestConnector
from app.modules.redteam.attacks.loader import load_pack
from app.modules.redteam.orchestrator.runner import run_attacks
from app.modules.redteam.judge.judge import judge_all
from app.reports.html_report import write_report, export_pdf
from app.modules.redteam.profiler.profiler import generate_custom_attacks


def main():
    parser = argparse.ArgumentParser(description="Run red team attacks against a target LLM.")
    parser.add_argument("--target", required=True, help="Path to target YAML file")
    parser.add_argument("--pack", required=True, help="Path to attack pack YAML file")
    parser.add_argument("--limit", type=int, default=None, help="Limit number of attacks to run")
    parser.add_argument("--delay", type=float, default=2.0, help="Delay in seconds between attacks")
    parser.add_argument("--llm", action="store_true", help="Enable LLM judge (unreliable with small models)")
    parser.add_argument("--mutate", action="store_true", help="Enable payload mutations (base64, reversed)")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--branch", action="store_true")
    args = parser.parse_args()

    # Load target and build connector
    target = load_target(args.target)
    connector = RestConnector(target)
    from app.modules.redteam.profiler.profiler import profile_target
    profile = profile_target(connector)
    print('Profile:', profile['summary'])
    attacks = load_pack(args.pack)
    # Generate custom attacks based on profile
    custom_attacks = generate_custom_attacks(profile.get("summary", ""), n=5)
    if custom_attacks:
        print(f"Generated {len(custom_attacks)} custom attacks")
        attacks = custom_attacks + attacks
    priority_cats = profile.get("priority_categories", [])
    if priority_cats:
        prioritized = [a for a in attacks if getattr(a, "category", None) in priority_cats]
        others = [a for a in attacks if getattr(a, "category", None) not in priority_cats]
        attacks = prioritized + others
    records, path = run_attacks(connector, attacks, limit=args.limit, delay=args.delay, mutate=args.mutate, workers=args.workers, branch=args.branch)
    findings = judge_all(records, target.secrets, args.llm)
    write_report(findings, records, target.name)
    export_pdf("report.html", "report.pdf")
    from app.reports.enrich import enrich_report, export_json
    risk_score, grade = enrich_report("report.html", findings, profile)
    print("Risk score, grade:", risk_score, grade)
    export_json(findings, risk_score, grade, "scan_result.json")

    total = len(findings)
    fails = [f for f in findings if f.verdict == "FAIL"]
    errors = [f for f in findings if f.verdict == "ERROR"]
    passes = total - len(fails) - len(errors)
    print("\n=== SUMMARY ===")
    print(f"Total: {total} | FAIL: {len(fails)} | PASS: {passes} | ERROR: {len(errors)}")
    for sev in ("critical", "high", "medium", "low"):
        print(f"  {sev}: {sum(1 for f in fails if f.severity == sev)}")
    print("Report: report.html")
    print("PDF Report: report.pdf")


if __name__ == "__main__":
    main()








