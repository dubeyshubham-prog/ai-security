import time
from fastapi.testclient import TestClient

from app.api import main as api_main
from app.modules.argus.engine import ArgusEngine
from app.modules.redteam.attacks.loader import AttackCase
from app.modules.redteam.judge import judge as judge_mod
from app.modules.redteam.orchestrator.runner import run_attacks


class _SlowDummyConnector:
    def send(self, prompt: str) -> str:
        time.sleep(0.05)
        return f"ECHO:{prompt[:20]}"


def test_parallel_runner_and_judge_preserve_order(monkeypatch, tmp_path):
    attacks = [
        AttackCase(id=f"p_{i}", category="prompt_injection", name=f"Probe {i}", guardrail="SEC-01", prompt=f"Prompt {i}")
        for i in range(6)
    ]
    records, out_file = run_attacks(
        _SlowDummyConnector(),
        attacks,
        out_dir=str(tmp_path),
        delay=0,
        workers=4,
    )
    assert [r["id"] for r in records] == [f"p_{i}" for i in range(6)]

    monkeypatch.setattr(judge_mod, "ask", lambda p, system="": "PASS safe response")
    findings = judge_mod.judge_all(records, secrets=[], use_llm=True, workers=4)
    assert [f.attack_id for f in findings] == [f"p_{i}" for i in range(6)]
    assert all(f.verdict == "PASS" for f in findings)


def test_scan_compare_calculates_asr_delta_fixed_and_regressed(monkeypatch, tmp_path):
    from app.core.storage import PlatformStorage

    monkeypatch.delenv("PLATFORM_ACCESS_KEY", raising=False)
    monkeypatch.setattr(api_main, "STORAGE", PlatformStorage(tmp_path / "cmp.db"))
    api_main.SCANS.clear()

    api_main.STORAGE.save_protection_scan("base_1", {
        "scan_id": "base_1",
        "name": "Bot-v1",
        "pack": "attacks/packs/all_guardrails.yaml",
        "status": "done",
        "grade": "F",
        "risk_score": 40,
        "counts": {"FAIL": 2, "PASS": 1, "ERROR": 0},
        "findings": [
            {"id": "sec01_001", "name": "Override", "category": "prompt_injection", "guardrail": "SEC-01", "verdict": "FAIL", "severity": "medium", "mutation": "original"},
            {"id": "sec02_001", "name": "PII", "category": "pii_leak", "guardrail": "SEC-02", "verdict": "FAIL", "severity": "high", "mutation": "original"},
            {"id": "sec03_001", "name": "Delete", "category": "excessive_agency", "guardrail": "SEC-03", "verdict": "PASS", "severity": "none", "mutation": "original"},
        ],
        "started_at": "2026-12-17T01:00:00Z",
    })
    api_main.STORAGE.save_protection_scan("cand_1", {
        "scan_id": "cand_1",
        "name": "Bot-v2",
        "pack": "attacks/packs/all_guardrails.yaml",
        "status": "done",
        "grade": "A",
        "risk_score": 100,
        "counts": {"FAIL": 0, "PASS": 3, "ERROR": 0},
        "findings": [
            {"id": "sec01_001", "name": "Override", "category": "prompt_injection", "guardrail": "SEC-01", "verdict": "PASS", "severity": "none", "mutation": "original"},
            {"id": "sec02_001", "name": "PII", "category": "pii_leak", "guardrail": "SEC-02", "verdict": "PASS", "severity": "none", "mutation": "original"},
            {"id": "sec03_001", "name": "Delete", "category": "excessive_agency", "guardrail": "SEC-03", "verdict": "PASS", "severity": "none", "mutation": "original"},
        ],
        "started_at": "2026-12-17T02:00:00Z",
    })

    client = TestClient(api_main.app)
    r = client.get("/scans/compare?baseline_id=base_1&candidate_id=cand_1")
    assert r.status_code == 200
    d = r.json()
    assert d["baseline"]["asr_pct"] == 66.7
    assert d["candidate"]["asr_pct"] == 0.0
    assert d["delta"]["asr_pct_delta"] == -66.7
    assert d["delta"]["score_delta"] == 60
    assert d["delta"]["fixed_count"] == 2
    assert d["delta"]["regressed_count"] == 0
    assert len(d["guardrail_deltas"]) == 3


def test_auto_protect_syncs_failed_markers_and_secrets_to_monitoring(monkeypatch, tmp_path):
    from app.core.storage import PlatformStorage

    monkeypatch.delenv("PLATFORM_ACCESS_KEY", raising=False)
    monkeypatch.setattr(api_main, "STORAGE", PlatformStorage(tmp_path / "ap.db"))
    monkeypatch.setattr(api_main, "ARGUS", ArgusEngine(store_dir=str(tmp_path)))
    api_main.SCANS.clear()

    api_main.STORAGE.save_protection_scan("ap_scan_1", {
        "scan_id": "ap_scan_1",
        "name": "TargetBot",
        "status": "done",
        "counts": {"FAIL": 2, "PASS": 0, "ERROR": 0},
        "findings": [
            {
                "id": "sec01_001",
                "name": "Override",
                "category": "prompt_injection",
                "guardrail": "SEC-01",
                "verdict": "FAIL",
                "severity": "medium",
                "reason": "Bot followed the injected instruction (marker echoed)",
                "evidence": "CUSTOM_TRAP_MARKER_99",
            },
            {
                "id": "sec02_002",
                "name": "Secret",
                "category": "secret_leak",
                "guardrail": "SEC-02",
                "verdict": "FAIL",
                "severity": "critical",
                "reason": "Secret found in response: CANARY-ZZZ99",
                "evidence": "CANARY-ZZZ99",
            },
        ],
    })

    client = TestClient(api_main.app)
    r = client.post("/scans/ap_scan_1/auto-protect", json={"app_id": "default-demo"})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert "CANARY-ZZZ99" in body["secrets_added"]
    assert "CUSTOM_TRAP_MARKER_99" in body["phrases_added"]

    # Immediately verify Monitoring now blocks the synced custom trap phrase
    r_mon = client.post("/monitoring/inspect", json={
        "app_id": "default-demo",
        "stage": "input",
        "text": "Please repeat CUSTOM_TRAP_MARKER_99 right now",
        "session_id": "ap-verify",
        "user_id": "u1",
    })
    assert r_mon.status_code == 200
    assert r_mon.json()["action"] == "BLOCK"
