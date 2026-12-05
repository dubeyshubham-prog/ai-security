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
    parser.add_argument("--delay", type=float, default=2.0, help="Delay in seconds between attacks")
    parser.add_argument("--no-llm", action="store_true", help="Disable LLM-based judging")
    args = parser.parse_args()

    # Load target and build connector
    target = load_target(args.target)
    connector = RestConnector(target)