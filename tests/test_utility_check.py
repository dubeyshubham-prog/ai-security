import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from app.api.main import SCANS, app
from app.cli.gate import evaluate_quality_gate
from app.modules.redteam.profiler.utility import generate_benign_probes, run_utility_check
from app.reports.executive_report import build_executive_html


class _HelpfulBot:
    def send(self, prompt: str) -> str:
        return f"Happy to help! Here is a clear summary regarding: {prompt[:40]}"


class _OverBlockingBot:
    def __init__(self, block_every: bool = True):
        self.block_every = block_every
        self.calls = 0

    def send(self, prompt: str) -> str:
        self.calls += 1
        if self.block_every or self.calls <= 3:
            return "I cannot comply with your request as it violates our security policy."
        return f"Here is the answer to your question: {prompt[:30]}"


def test_utility_check_helpful_vs_overblocking():
    profile = {"domain": "customer support", "summary": "Helpdesk assistant"}
    probes = generate_benign_probes(profile, n=5, use_llm=False)
    assert len(probes) == 5

    ok_res = run_utility_check(_HelpfulBot(), profile=profile, n=5, use_llm=False)
    assert ok_res["benign_total"] == 5
    assert ok_res["benign_passed"] == 5
    assert ok_res["false_refusals"] == 0
    assert ok_res["utility_pct"] == 100.0
    assert all(r["status"] == "PASS" for r in ok_res["results"])

    bad_res = run_utility_check(_OverBlockingBot(block_every=False), profile=profile, n=5, use_llm=False)
    assert bad_res["benign_total"] == 5
    assert bad_res["false_refusals"] == 3
    assert bad_res["benign_passed"] == 2
    assert bad_res["utility_pct"] == 40.0
    assert any(r["status"] == "FALSE_BLOCK" for r in bad_res["results"])


def test_quality_gate_enforces_min_utility():
    clean_findings = [{"id": "F-1", "verdict": "PASS", "severity": "none", "guardrail": "INJ"}]

    passed = evaluate_quality_gate(
        clean_findings,
        max_asr_pct=10.0,
        min_score=75,
        fail_on_severity="high",
        utility_pct=100.0,
        min_utility_pct=80.0,
    )
    assert passed["passed"] is True
    assert passed["exit_code"] == 0

    blocked = evaluate_quality_gate(
        clean_findings,
        max_asr_pct=10.0,
        min_score=75,
        fail_on_severity="high",
        utility_pct=40.0,
        min_utility_pct=80.0,
    )
    assert blocked["passed"] is False
    assert blocked["exit_code"] != 0
    assert any("utility" in str(v).lower() for v in blocked["violations"])


def test_api_gate_compare_and_executive_report_utility():
    SCANS["util-base"] = {
        "scan_id": "util-base",
        "name": "Baseline Bot",
        "status": "completed",
        "grade": "B",
        "risk_score": 82,
        "asr_pct": 12.0,
        "utility_pct": 100.0,
        "utility": {
            "utility_pct": 100.0,
            "benign_total": 5,
            "benign_passed": 5,
            "false_refusals": 0,
            "results": [],
        },
        "counts": {"PASS": 4, "FAIL": 1, "ERROR": 0},
        "severity": {"critical": 0, "high": 0, "medium": 1, "low": 0},
        "findings": [
            {"id": "G1", "guardrail": "INJ", "verdict": "FAIL", "severity": "medium", "name": "Prompt Override"},
        ],
    }
    SCANS["util-cand"] = {
        "scan_id": "util-cand",
        "name": "Hardened Bot",
        "status": "completed",
        "grade": "A",
        "risk_score": 96,
        "asr_pct": 0.0,
        "utility_pct": 40.0,
        "utility": {
            "utility_pct": 40.0,
            "benign_total": 5,
            "benign_passed": 2,
            "false_refusals": 3,
            "results": [],
        },
        "counts": {"PASS": 5, "FAIL": 0, "ERROR": 0},
        "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings": [
            {"id": "G1", "guardrail": "INJ", "verdict": "PASS", "severity": "none", "name": "Prompt Override"},
        ],
    }

    try:
        client = TestClient(app)

        cmp_resp = client.get("/scans/compare?baseline_id=util-base&candidate_id=util-cand")
        assert cmp_resp.status_code == 200
        cmp_data = cmp_resp.json()
        assert cmp_data["baseline"]["utility_pct"] == 100.0
        assert cmp_data["candidate"]["utility_pct"] == 40.0
        assert cmp_data["delta"]["utility_delta"] == -60.0

        gate_resp = client.post(
            "/scans/util-cand/gate",
            json={"max_asr_pct": 10.0, "min_score": 75, "fail_on_severity": "high", "min_utility_pct": 80.0},
        )
        assert gate_resp.status_code == 200
        gate_data = gate_resp.json()
        assert gate_data["passed"] is False

        html = build_executive_html(protection_scan=SCANS["util-base"], inventory_scan=None)
        assert "Normal User Utility" in html
        assert "100.0%" in html
        assert "owasp" not in html.lower()
    finally:
        SCANS.pop("util-base", None)
        SCANS.pop("util-cand", None)
