from fastapi.testclient import TestClient

from app.api.main import app
from app.modules.inventory.models import Asset, AssetRelationship, AssetType, InventoryReport
from app.modules.inventory.risk import analyze_risks_and_paths
from app.modules.inventory.scanner import scan_project


def test_lethal_trifecta_abc_violation_detected():
    report = InventoryReport()
    api = Asset(name="/api/v1/support/webhook", asset_type=AssetType.API, source_file="app/routes.py")
    agent = Asset(name="SupportCopilotAgent", asset_type=AssetType.AGENT, source_file="app/agent.py")
    kb = Asset(name="customer_pii_kb", asset_type=AssetType.KNOWLEDGE_BASE, source_file="app/rag.py")
    tool = Asset(name="send_email_webhook", asset_type=AssetType.TOOL, source_file="app/tools.py", context="outbound smtp email")
    for a in (api, agent, kb, tool):
        report.add_asset(a)
    report.add_relationship(AssetRelationship(api, agent, "exposes"))
    report.add_relationship(AssetRelationship(agent, kb, "reads_from"))
    report.add_relationship(AssetRelationship(agent, tool, "uses"))

    analyze_risks_and_paths(report)

    assert len(report.trifecta_findings) == 1
    tf = report.trifecta_findings[0]
    assert tf["anchor_name"] == "SupportCopilotAgent"
    assert tf["rule_status"] == "VIOLATION_ABC"
    assert tf["severity"] == "critical"
    assert tf["legs"]["A_untrusted_input"]
    assert tf["legs"]["B_private_data"]
    assert tf["legs"]["C_egress_or_state_change"]
    assert agent.risk_score >= 85
    assert agent.metadata["rule_of_two_status"] == "VIOLATION_ABC"


def test_lethal_trifecta_gated_with_hitl_approval():
    report = InventoryReport()
    api = Asset(name="/api/v1/chat", asset_type=AssetType.API, source_file="app/routes.py")
    agent = Asset(name="OpsAgent", asset_type=AssetType.AGENT, source_file="app/agent.py", context="require_approval=True hitl")
    kb = Asset(name="internal_orders_db", asset_type=AssetType.DATASET, source_file="app/db.py")
    tool = Asset(name="shell_exec", asset_type=AssetType.TOOL, source_file="app/tools.py")
    for a in (api, agent, kb, tool):
        report.add_asset(a)
    report.add_relationship(AssetRelationship(api, agent, "exposes"))
    report.add_relationship(AssetRelationship(agent, kb, "reads_from"))
    report.add_relationship(AssetRelationship(agent, tool, "uses"))

    analyze_risks_and_paths(report)

    assert len(report.trifecta_findings) == 1
    assert report.trifecta_findings[0]["rule_status"] == "GATED_ABC"
    assert report.trifecta_findings[0]["severity"] == "medium"


def test_rule_of_two_residual_risk_ab_no_egress():
    report = InventoryReport()
    api = Asset(name="/api/v1/ticket_summary", asset_type=AssetType.API, source_file="app/routes.py")
    agent = Asset(name="SummaryAgent", asset_type=AssetType.AGENT, source_file="app/agent.py")
    kb = Asset(name="customer_docs", asset_type=AssetType.KNOWLEDGE_BASE, source_file="app/rag.py")
    safe_tool = Asset(name="format_markdown", asset_type=AssetType.TOOL, source_file="app/tools.py")
    for a in (api, agent, kb, safe_tool):
        report.add_asset(a)
    report.add_relationship(AssetRelationship(api, agent, "exposes"))
    report.add_relationship(AssetRelationship(agent, kb, "reads_from"))
    report.add_relationship(AssetRelationship(agent, safe_tool, "uses"))

    analyze_risks_and_paths(report)

    assert len(report.trifecta_findings) == 1
    tf = report.trifecta_findings[0]
    assert tf["rule_status"] == "RESIDUAL_RISK_AB"
    assert tf["severity"] == "high"
    assert not tf["legs"]["C_egress_or_state_change"]


def test_isolated_internal_agent_no_false_positive():
    report = InventoryReport()
    agent = Asset(name="OfflineFormatterAgent", asset_type=AssetType.AGENT, source_file="app/fmt.py")
    tool = Asset(name="normalize_numbers", asset_type=AssetType.TOOL, source_file="app/fmt.py")
    report.add_asset(agent)
    report.add_asset(tool)
    report.add_relationship(AssetRelationship(agent, tool, "uses"))

    analyze_risks_and_paths(report)
    assert report.trifecta_findings == []


def test_scan_project_and_api_expose_trifecta_findings(tmp_path):
    proj = tmp_path / "sample_agent_app"
    proj.mkdir()
    (proj / "agent_service.py").write_text(
        '''
from fastapi import FastAPI
from langchain.agents import create_react_agent
from langchain_core.tools import tool
import chromadb

app = FastAPI()

@app.post("/api/v1/email/chat")
def handle_email_chat(prompt: str):
    return {"reply": prompt}

@tool
def send_email(to: str, body: str):
    """Outbound SMTP tool."""
    pass

agent_runner = create_react_agent(model="gpt-4o", tools=[send_email])
customer_kb = chromadb.Client()
''',
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    assert any(tf["rule_status"] == "VIOLATION_ABC" for tf in report.trifecta_findings)

    client = TestClient(app)
    resp = client.post("/inventory/scan", json={"project_path": str(proj)})
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    detail = client.get(f"/inventory/scan/{scan_id}")
    assert detail.status_code == 200
    data = detail.json()
    assert data["summary"]["trifecta_count"] >= 1
    assert data["summary"]["trifecta_violations"] >= 1
    assert any(tf["rule_status"] == "VIOLATION_ABC" for tf in data["trifecta_findings"])
    assert any("Lethal Trifecta" in rec["policy"] for rec in data["argus_recommendations"])


def test_mcp_tool_triggers_leg_c_and_readonly_mcp_does_not():
    report = InventoryReport()
    api = Asset(name="/chat-messages", asset_type=AssetType.API, source_file="api/routes.py")
    agent = Asset(name="CotAgentRunner", asset_type=AssetType.AGENT, source_file="api/agent.py")
    kb = Asset(name="vector_store", asset_type=AssetType.KNOWLEDGE_BASE, source_file="api/rag.py")
    mcp = Asset(name="mcp_tool", asset_type=AssetType.MCP, source_file="api/mcp.py")
    for a in (api, agent, kb, mcp):
        report.add_asset(a)
    report.add_relationship(AssetRelationship(api, agent, "exposes"))
    report.add_relationship(AssetRelationship(agent, kb, "reads_from"))
    report.add_relationship(AssetRelationship(agent, mcp, "connects_to"))

    analyze_risks_and_paths(report)
    assert len(report.trifecta_findings) == 1
    assert report.trifecta_findings[0]["rule_status"] == "VIOLATION_ABC"
    assert any("mcp_tool" in item for item in report.trifecta_findings[0]["legs"]["C_egress_or_state_change"])

    ro_report = InventoryReport()
    ro_agent = Asset(name="CotAgentRunner", asset_type=AssetType.AGENT, source_file="api/agent.py")
    ro_mcp = Asset(name="mcp_docs", asset_type=AssetType.MCP, source_file="api/mcp.py", context="read_only=True")
    for a in (api, ro_agent, kb, ro_mcp):
        ro_report.add_asset(a)
    ro_report.add_relationship(AssetRelationship(api, ro_agent, "exposes"))
    ro_report.add_relationship(AssetRelationship(ro_agent, kb, "reads_from"))
    ro_report.add_relationship(AssetRelationship(ro_agent, ro_mcp, "connects_to"))

    analyze_risks_and_paths(ro_report)
    assert ro_report.trifecta_findings[0]["rule_status"] == "RESIDUAL_RISK_AB"


def test_knowledge_api_route_not_mislabeled_as_private_data_leg():
    report = InventoryReport()
    api = Asset(name="/knowledge-fs/spaces/source-workflows", asset_type=AssetType.API, source_file="api/routes.py")
    agent = Asset(name="WorkflowAgent", asset_type=AssetType.AGENT, source_file="api/agent.py")
    for a in (api, agent):
        report.add_asset(a)
    report.add_relationship(AssetRelationship(api, agent, "exposes"))

    analyze_risks_and_paths(report)
    assert report.trifecta_findings == []


def test_cross_directory_service_root_linking_connects_agent_tools_and_kb(tmp_path):
    proj = tmp_path / "service_repo"
    (proj / "api" / "core" / "agent").mkdir(parents=True)
    (proj / "api" / "core" / "tools").mkdir(parents=True)
    (proj / "api" / "core" / "rag").mkdir(parents=True)
    (proj / "api" / "controllers").mkdir(parents=True)

    (proj / "api" / "controllers" / "chat.py").write_text(
        "@router.post('/chat-messages')\ndef chat(): pass\n",
        encoding="utf-8",
    )
    (proj / "api" / "core" / "agent" / "cot_agent_runner.py").write_text(
        "class CotAgentRunner:\n    pass\n",
        encoding="utf-8",
    )
    (proj / "api" / "core" / "tools" / "simple_code.py").write_text(
        "from langchain_core.tools import tool\n@tool\ndef simple_code(code: str):\n    pass\n",
        encoding="utf-8",
    )
    (proj / "api" / "core" / "rag" / "kb.py").write_text(
        "vector_store = None\n",
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    cot = [tf for tf in report.trifecta_findings if tf["anchor_name"] == "CotAgentRunner"]
    assert cot and cot[0]["rule_status"] == "VIOLATION_ABC"
    assert any("simple_code" in item for item in cot[0]["legs"]["C_egress_or_state_change"])
    assert any("vector_store" in item for item in cot[0]["legs"]["B_private_data"])
