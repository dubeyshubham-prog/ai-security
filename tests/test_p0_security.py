import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.api import main as api_main
from app.core.storage import PlatformStorage
from app.modules.inventory.models import AssetType
from app.modules.inventory.scanner import scan_project


def test_discovery_excludes_dify_provider_yaml_and_base_classes_and_keeps_large_csv(tmp_path: Path):
    # Provider manifest (should NOT be treated as a tool)
    prov_dir = tmp_path / "api" / "core" / "tools" / "builtin_tool" / "providers" / "audio"
    prov_dir.mkdir(parents=True)
    (prov_dir / "audio.yaml").write_text("identity:\n  name: audio\n  author: Dify\n", encoding="utf-8")

    # Actual tool YAML (SHOULD be treated as a tool)
    tools_dir = prov_dir / "tools"
    tools_dir.mkdir(parents=True)
    (tools_dir / "asr.yaml").write_text("identity:\n  name: asr\n  author: Dify\n", encoding="utf-8")

    # Internal Python base classes (should NOT be counted as callable tools)
    (tmp_path / "api" / "core" / "tools" / "tool_manager.py").write_text(
        "class BuiltinTool:\n    pass\nclass WorkflowTool:\n    pass\nclass ApiTool:\n    pass\n",
        encoding="utf-8",
    )

    # Oversized >256KB dataset file (SHOULD still register as Dataset)
    big_csv = tmp_path / "data" / "training_large.csv"
    big_csv.parent.mkdir(parents=True)
    big_csv.write_bytes(b"col1,col2\n" + b"a,b\n" * 80000)
    assert big_csv.stat().st_size > 256 * 1024

    report = scan_project(str(tmp_path))
    tool_names = [a.name for a in report.get_assets_by_type(AssetType.TOOL)]
    assert tool_names == ["asr"]

    dataset_names = [a.name for a in report.get_assets_by_type(AssetType.DATASET)]
    assert "training_large.csv" in dataset_names


def test_sqlite_persistence_survives_reinit(tmp_path: Path):
    db_file = tmp_path / "test_sec.db"
    st1 = PlatformStorage(db_file)
    st1.save_protection_scan(
        "scan123",
        {"scan_id": "scan123", "name": "DemoBot", "status": "done", "grade": "B", "risk_score": 82, "counts": {"FAIL": 1}, "started_at": "2026-12-11T00:00:00Z"},
        report_html="<html><body>Report OK</body></html>",
    )
    st1.save_inventory_scan(
        "inv123",
        {"scan_id": "inv123", "project_path": "/tmp/app", "status": "done", "scanned_at": "2026-12-11T00:00:00Z", "summary": {"total_assets": 5}},
    )
    st1.save_baseline("/tmp/app", {"model:gpt-4o:a.py"}, "2026-12-11T00:00:00Z")

    # Open a brand-new PlatformStorage instance against the same DB
    st2 = PlatformStorage(db_file)
    assert st2.get_protection_scan("scan123")["grade"] == "B"
    assert "Report OK" in st2.get_protection_report_html("scan123")
    assert st2.get_inventory_scan("inv123")["summary"]["total_assets"] == 5
    assert st2.get_baseline("/tmp/app") == {"model:gpt-4o:a.py"}


def test_auth_gate_enforced_when_access_key_configured(monkeypatch):
    monkeypatch.setenv("PLATFORM_ACCESS_KEY", "super-secret-pilot-key")
    client = TestClient(api_main.app)

    # /health and /auth/status remain reachable
    assert client.get("/health").status_code == 200
    st = client.get("/auth/status")
    assert st.status_code == 200
    assert st.json() == {"auth_required": True, "authenticated": False}

    # Protected endpoints reject unauthenticated callers
    assert client.get("/discovery/scans").status_code == 401
    assert client.get("/scans").status_code == 401
    assert client.get("/monitoring/dashboard").status_code == 401

    # Wrong key rejected
    assert client.post("/auth/login", json={"access_key": "wrong"}).status_code == 401

    # Correct key unlocks endpoints via session cookie
    ok_login = client.post("/auth/login", json={"access_key": "super-secret-pilot-key"})
    assert ok_login.status_code == 200
    assert ok_login.json()["ok"] is True

    assert client.get("/auth/status").json()["authenticated"] is True
    assert client.get("/discovery/scans").status_code == 200
    assert client.get("/monitoring/dashboard").status_code == 200

    # Logout locks again
    assert client.post("/auth/logout").status_code == 200
    assert client.get("/discovery/scans").status_code == 401


def test_private_github_scan_uses_pat_and_never_persists_token(monkeypatch):
    captured = {}

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("private-ai-app-abc123/main.py", 'model_name = "gpt-4o"\nSYSTEM_PROMPT = "internal"\n')
    zip_bytes = buf.getvalue()

    class DummyResp:
        status_code = 200
        content = zip_bytes

        def raise_for_status(self):
            pass

    class DummyClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url, headers=None):
            captured["url"] = url
            captured["headers"] = headers or {}
            return DummyResp()

    monkeypatch.setattr(api_main.httpx, "Client", DummyClient)
    monkeypatch.delenv("PLATFORM_ACCESS_KEY", raising=False)

    client = TestClient(api_main.app)
    r = client.post(
        "/discovery/scan",
        json={"project_path": "https://github.com/acme-corp/private-ai", "github_token": "ghp_secret_test_token"},
    )
    assert r.status_code == 200
    assert captured["url"] == "https://api.github.com/repos/acme-corp/private-ai/zipball"
    assert captured["headers"].get("Authorization") == "Bearer ghp_secret_test_token"

    scan_id = r.json()["scan_id"]
    detail = client.get(f"/discovery/scan/{scan_id}").json()
    assert detail["project_path"] == "https://github.com/acme-corp/private-ai"
    assert "ghp_secret_test_token" not in str(detail)
