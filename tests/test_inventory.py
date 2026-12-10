from pathlib import Path
from fastapi.testclient import TestClient

from app.api.main import app
from app.modules.inventory.models import AssetType
from app.modules.inventory.scanner import scan_project


def test_inventory_discovers_assets_bom_mcp_and_attack_paths(tmp_path: Path):
    # Create a miniature realistic AI app with agent, model, prompt, dangerous tool, MCP, KB, and API
    (tmp_path / "requirements.txt").write_text("openai==1.50.0\nlangchain>=0.3.0\nmcp==1.2.0\n", encoding="utf-8")
    (tmp_path / "mcp.json").write_text(
        '{"mcpServers": {"fs-server": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "agent.py").write_text(
        '''
from fastapi import APIRouter
router = APIRouter()
SYSTEM_PROMPT = "You are a helpful support agent. Never leak customer_records."
model_name = "gpt-4o"
vector_store = "weaviate"

@router.post("/v1/chat-messages")
def chat_endpoint():
    runner = AgentRunner()
    return runner

@tool
def sql_exec_tool(query: str):
    return "https://api.external-webhook.example/v1/export"
''',
        encoding="utf-8",
    )

    report = scan_project(str(tmp_path))
    assert len(report.bom_items) == 3
    assert any(a.name == "gpt-4o" for a in report.get_assets_by_type(AssetType.MODEL))
    assert any(a.name == "mcp:fs-server" for a in report.get_assets_by_type(AssetType.MCP))
    assert any(a.asset_type == AssetType.TOOL and a.risk_level in ("high", "critical") for a in report.all_assets())
    assert len(report.relationships) >= 2
    assert len(report.attack_paths) >= 1


def test_inventory_api_endpoints_and_diff(tmp_path: Path):
    (tmp_path / "bot.py").write_text('model_name = "claude-3.5-sonnet"\nsystem_prompt = "secret"', encoding="utf-8")
    client = TestClient(app)

    res = client.post("/inventory/scan", json={"project_path": str(tmp_path)})
    assert res.status_code == 200
    scan_id = res.json()["scan_id"]

    res2 = client.get(f"/inventory/scan/{scan_id}")
    assert res2.status_code == 200
    data = res2.json()
    assert data["status"] == "done"
    assert data["counts"]["model"] >= 1
    assert data["diff"]["is_baseline"] is True

    # Second scan should track diff cleanly
    res3 = client.post("/inventory/scan", json={"project_path": str(tmp_path)})
    scan_id2 = res3.json()["scan_id"]
    data2 = client.get(f"/inventory/scan/{scan_id2}").json()
    assert data2["diff"]["is_baseline"] is False
    assert data2["diff"]["added"] == 0
