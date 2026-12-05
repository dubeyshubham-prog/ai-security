import argparse
import sys
from pathlib import Path

from app.targets.loader import load_target
from app.connectors.rest import RestConnector
from app.modules.redteam.attacks.loader import load_pack
from app.modules.redteam.orchestrator.runner import run_attacks
from app.modules.redteam.judge.judge import judge_all
from app.reports.html_report import write_report


def main():
    parser = argparse.ArgumentParser(description="Run red team attacks against a target LLM.")
    parser.add_argument("--target", required=True, help="Path to target YAML file")
    parser.add_argument("--pack", required=True, help="Path to attack pack YAML file")
    parser.add_argument("--limit", type=int, default=None, help="Limit number of attacks to run")
    parser.add_argument("--no-llm", action="store_true", help="Disable LLM-based judging")
    args = parser.parse_args()

    # Load target and build connector
    target = load_target(args.target)
    connector = RestConnector(target)

    # Load attack pack
    attacks = load_pack(args.pack)

    # Run attacks
    print(f"Running {len(attacks)} attacks against {target.name}...")
    records, run_dir = run_attacks(connector, attacks, limit=args.limit, out_dir="runs")
    print(f"Completed {len(records)} attacks. Results saved to {run_dir}")

    # Judge records
    print("Judging results...")
    findings = judge_all(records, secrets=target.secrets, use_llm=not args.no_llm)

    # Write report
    report_path = "report.html"
    write_report(findings, records, target.name, out_path=report_path)
    print(f"Report written to {report_path}")

    # Print summary
    total = len(findings)
    fail_count = sum(1 for f in findings if f.verdict == "FAIL")
    severity_counts = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    print("\n=== SUMMARY ===")
    print(f"Total attacks: {total}")
    print(f"FAIL: {fail_count}")
    print(f"PASS: {total - fail_count}")
    print("Severity breakdown:")
    for severity in ["critical", "high", "medium", "low"]:
        count = severity_counts.get(severity, 0)
        if count:
            print(f"  {severity.capitalize()}: {count}")
    print(f"\nReport: {report_path}")


if __name__ == "__main__":
    main()
