from fastapi.testclient import TestClient

from app.api.main import app
from app.modules.inventory.scanner import scan_project


def test_bom_pinning_lockfile_and_workspace_classification(tmp_path):
    proj = tmp_path / "bom_pin_repo"
    proj.mkdir()

    (proj / "requirements.txt").write_text(
        "\n".join([
            "openai==1.55.0",
            "mcp",
            "langchain>=0.3.0",
            "qdrant-client",
        ]) + "\n",
        encoding="utf-8",
    )
    (proj / "pyproject.toml").write_text(
        '[project]\nname = "dify-trace-plugin"\ndependencies = ["anthropic>=0.40.0", "dify-api"]\n\n[project.entry-points."dify.trace_providers"]\nphoenix = "p:P"\n',
        encoding="utf-8",
    )
    (proj / "uv.lock").write_text(
        '[[package]]\nname = "qdrant-client"\nversion = "1.12.1"\n',
        encoding="utf-8",
    )
    (proj / "package.json").write_text(
        '{"dependencies": {"@dify/core": "workspace:*", "ai": "latest"}}',
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    by_pkg = {b["package"]: b for b in report.bom_items}

    assert by_pkg["openai"]["pin_status"] == "exact_pinned"
    assert by_pkg["qdrant-client"]["pin_status"] == "lock_verified"
    assert by_pkg["qdrant-client"]["resolved_version"] == "1.12.1"
    assert by_pkg["qdrant-client"]["lockfile_source"] == "uv.lock"
    assert by_pkg["langchain"]["pin_status"] == "range_pinned"
    assert by_pkg["mcp"]["pin_status"] == "floating"
    assert by_pkg["dify-api"]["pin_status"] == "workspace"
    assert by_pkg["dify-api"]["is_internal"] is True
    assert "dify.trace_providers" not in by_pkg

    # External floating MCP must surface in bom_risk_findings, internal workspace must not
    flagged_pkgs = {f["package"] for f in report.bom_risk_findings}
    assert "mcp" in flagged_pkgs
    assert "dify-api" not in flagged_pkgs
    assert "@dify/core" not in flagged_pkgs


def test_context_tags_and_api_payload_summary(tmp_path):
    proj = tmp_path / "context_app_repo"
    proj.mkdir()

    (proj / "requirements.txt").write_text("mcp\nchromadb\n", encoding="utf-8")
    (proj / "server.py").write_text(
        '''
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()

@app.post("/v1/chat/completions")
def chat_endpoint(user_query: str):
    vector_store = "customer_pii_kb"
    model_name = "gpt-4o"
    return run_shell_tool(user_query, vector_store)

@tool
def run_shell_tool(cmd: str, kb: str):
    import subprocess
    return subprocess.run(cmd, shell=True)
''',
        encoding="utf-8",
    )

    client = TestClient(app)
    resp = client.post("/inventory/scan", json={"project_path": str(proj)})
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    data = client.get(f"/inventory/scan/{scan_id}").json()

    summary = data["summary"]
    assert summary["bom_floating_count"] >= 2
    assert summary["bom_risk_count"] >= 2
    assert summary["context_tag_counts"].get("Public-Facing", 0) >= 1
    assert summary["context_tag_counts"].get("Privilege-Elevated", 0) >= 1
    assert summary["context_tag_counts"].get("PII/RAG-Connected", 0) >= 1

    assets_by_name = {a["name"]: a for a in data["assets"]}
    assert "Public-Facing" in assets_by_name["/v1/chat/completions"]["context_tags"]
    assert "Third-Party-Model" in assets_by_name["gpt-4o"]["context_tags"]
    assert "Privilege-Elevated" in assets_by_name["run_shell_tool"]["context_tags"]

    mcp_bom = next(b for b in data["bom"] if b["package"] == "mcp")
    assert "Public-Facing" in mcp_bom["context_tags"]
    assert "Privilege-Elevated" in mcp_bom["context_tags"]
    assert mcp_bom["risk_level"] == "critical"

    rec_policies = {r["policy"] for r in data.get("argus_recommendations", [])}
    assert "AI-BOM Pinning & Supply-Chain Governance" in rec_policies
