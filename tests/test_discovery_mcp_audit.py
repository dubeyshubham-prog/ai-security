import json
from fastapi.testclient import TestClient

from app.api.main import app
from app.modules.inventory.scanner import scan_project


def test_confused_deputy_elevated_mcp_wired_to_public_tickets(tmp_path):
    proj = tmp_path / "confused_deputy_app"
    proj.mkdir()
    (proj / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "supabase": {
                    "command": "npx",
                    "args": ["-y", "@supabase/mcp-server-supabase@0.1.4"],
                    "env": {
                        "SUPABASE_SERVICE_ROLE_KEY": "${SUPABASE_SERVICE_ROLE_KEY}",
                    },
                }
            }
        }),
        encoding="utf-8",
    )
    (proj / "agent.py").write_text(
        '''
from fastapi import FastAPI
from mcp import ClientSession

app = FastAPI()

@app.post("/api/v1/support/ticket")
def handle_ticket(body: str):
    return {"ok": True}

class TicketAgentRunner:
    def run(self):
        return ClientSession
''',
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    cd = [m for m in report.mcp_audit_findings if m["finding_type"] == "CONFUSED_DEPUTY"]
    assert cd, f"Expected CONFUSED_DEPUTY finding, got {report.mcp_audit_findings}"
    assert cd[0]["severity"] == "critical"
    assert "supabase_service_role_key" in cd[0]["privilege_signals"]
    assert any("ticket" in c for c in cd[0]["public_channels"])


def test_unpinned_npx_vs_pinned_mcp_supply_chain(tmp_path):
    proj = tmp_path / "mcp_supply_chain"
    proj.mkdir()
    (proj / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "github_unpinned": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                },
                "sqlite_pinned": {
                    "command": "npx",
                    "args": ["@modelcontextprotocol/server-sqlite@1.2.3"],
                },
            }
        }),
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    by_name = {m["anchor_name"]: m for m in report.mcp_audit_findings}
    assert by_name["mcp:github_unpinned"]["finding_type"] == "UNPINNED_MCP_SUPPLY_CHAIN"
    assert by_name["mcp:github_unpinned"]["unpinned_spec"] == "@modelcontextprotocol/server-github"
    assert "Unpinned npx MCP package" in (by_name["mcp:github_unpinned"]["unpinned_reason"] or "")
    assert not by_name["mcp:sqlite_pinned"].get("unpinned_reason")


def test_hardcoded_mcp_credential_never_leaks_literal_value(tmp_path):
    proj = tmp_path / "mcp_hardcoded"
    proj.mkdir()
    literal_secret = "ghp_SuperSecretTokenValue1234567890"
    (proj / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "custom_mcp": {
                    "type": "streamableHttp",
                    "url": "https://mcp.internal.example/v1",
                    "headers": {"Authorization": f"Bearer {literal_secret}"},
                }
            }
        }),
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    assert any(m["finding_type"] == "HARDCODED_MCP_CREDENTIAL" for m in report.mcp_audit_findings)
    serialized = json.dumps(report.mcp_audit_findings)
    assert literal_secret not in serialized
    assert "Authorization" in serialized


def test_code_level_uvx_unpinned_and_api_exposure(tmp_path):
    proj = tmp_path / "uvx_code_app"
    proj.mkdir()
    (proj / "mcp_client.py").write_text(
        '''
from mcp import ClientSession

def connect_mcp():
    command = "uvx"
    args = ["mcp-server-git"]
    return ClientSession
''',
        encoding="utf-8",
    )

    client = TestClient(app)
    resp = client.post("/inventory/scan", json={"project_path": str(proj)})
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    data = client.get(f"/inventory/scan/{scan_id}").json()
    assert data["summary"]["mcp_audit_count"] >= 1
    assert data["summary"]["unpinned_mcp_count"] >= 1
    assert any(m["finding_type"] == "UNPINNED_MCP_SUPPLY_CHAIN" for m in data["mcp_audit_findings"])
    assert any("Confused-Deputy & MCP Key" in rec["policy"] for rec in data["argus_recommendations"])


def test_barrel_router_and_distant_admin_do_not_false_trigger_confused_deputy(tmp_path):
    proj = tmp_path / "router_noise_app"
    proj.mkdir()
    ctrl_dir = proj / "controllers" / "console"
    ctrl_dir.mkdir(parents=True)
    # Barrel __init__.py importing both personal_access_token and mcp_server far apart
    padding = "\n".join(f"    route_{i}," for i in range(30))
    (ctrl_dir / "__init__.py").write_text(
        f"""
def register():
    from . import (
        personal_access_token,
{padding}
        mcp_server,
    )
    return mcp_server
""",
        encoding="utf-8",
    )
    # Distant sibling file mentioning mcp_server and generic admin role check far apart
    admin_pad = "\n".join(f"x_{i} = {i}" for i in range(25))
    (ctrl_dir / "enterprise.py").write_text(
        f"""
def check_access(role):
    return role == "admin"

{admin_pad}

def list_mcp():
    return mcp_server
""",
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    cd = [m for m in report.mcp_audit_findings if m["finding_type"] == "CONFUSED_DEPUTY"]
    assert not cd, f"Unexpected false-positive CONFUSED_DEPUTY: {cd}"

