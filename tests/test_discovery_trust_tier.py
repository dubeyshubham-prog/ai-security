from fastapi.testclient import TestClient

from app.api.main import app
from app.modules.inventory.scanner import scan_project


def test_trust_boundary_collapse_with_unfenced_prompt_mixing_and_tainted_rag(tmp_path):
    proj = tmp_path / "trust_collapse_app"
    proj.mkdir()
    (proj / "rag_ingest.py").write_text(
        '''
from fastapi import FastAPI

app = FastAPI()
vector_store = "internal_support_kb"

@app.post("/api/v1/public/ticket")
def submit_ticket(text: str):
    return {"ingested": vector_store}
''',
        encoding="utf-8",
    )
    (proj / "agent.py").write_text(
        '''
from fastapi import FastAPI

app = FastAPI()
vector_store = "internal_support_kb"

@app.post("/api/v1/public/email_webhook")
def receive_email(email_body: str):
    return {"ok": True}

class SupportAgentRunner:
    def build_prompt(self, retrieved_context: str, email_body: str):
        system_prompt = f"You are a support helper. Context: {retrieved_context} Email: {email_body}"
        return system_prompt
''',
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    tt = [f for f in report.trust_tier_findings if f["anchor_name"] == "SupportAgentRunner"]
    assert tt, f"Expected SupportAgentRunner finding in {report.trust_tier_findings}"
    assert tt[0]["finding_type"] == "TRUST_BOUNDARY_COLLAPSE"
    assert tt[0]["severity"] == "critical"
    assert not tt[0]["provenance_protected"]
    assert tt[0]["mixing_evidence"]
    assert tt[0]["tiers"]["tier1_untrusted"]
    assert tt[0]["tiers"]["tier3_trusted_tainted"]


def test_provenance_tags_isolate_prompt_mixing(tmp_path):
    proj = tmp_path / "provenance_safe_app"
    proj.mkdir()
    (proj / "agent.py").write_text(
        '''
class SafeAgentRunner:
    def build_prompt(self, retrieved_context: str):
        # wrap_untrusted enforces structural boundary
        system_prompt = f"<untrusted_data source='rag'>{retrieved_context}</untrusted_data>"
        return system_prompt
''',
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    for f in report.trust_tier_findings:
        assert f["finding_type"] == "PROVENANCE_ISOLATED"
        assert f["provenance_protected"] is True
        assert f["severity"] == "low"


def test_trusted_surface_upstream_taint_and_api_payload(tmp_path):
    proj = tmp_path / "tainted_rag_app"
    proj.mkdir()
    (proj / "pipeline.py").write_text(
        '''
from fastapi import FastAPI

app = FastAPI()
knowledge_setting = {"store": "chromadb"}

@app.post("/api/v1/feedback/form")
def collect_feedback(payload: str):
    return {"saved": knowledge_setting}

class DocsAgentRunner:
    def run(self, rag_docs: str):
        prompt_template = "Answer using docs: {rag_docs}"
        return prompt_template
''',
        encoding="utf-8",
    )

    client = TestClient(app)
    resp = client.post("/inventory/scan", json={"project_path": str(proj)})
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    data = client.get(f"/inventory/scan/{scan_id}").json()

    assert data["summary"]["trust_tier_count"] >= 1
    assert data["summary"]["unprotected_mixing_count"] >= 1
    assert any(
        f["finding_type"] in ("TRUST_BOUNDARY_COLLAPSE", "UNFENCED_PROMPT_MIXING", "TRUSTED_SURFACE_TAINT")
        for f in data["trust_tier_findings"]
    )
    assert any("Provenance-Tagged Prompt Isolation" in rec["policy"] for rec in data["argus_recommendations"])


def test_generated_ts_contracts_ignored_and_inline_context_populates_tier3(tmp_path):
    proj = tmp_path / "clean_contracts_app"
    proj.mkdir()
    gen_dir = proj / "packages" / "contracts" / "generated" / "api"
    gen_dir.mkdir(parents=True)
    (gen_dir / "errors.gen.ts").write_text(
        'export const dataset_id = "https://api.internal/datasets/{document_id}"; // provenance',
        encoding="utf-8",
    )
    (proj / "prompt_builder.py").write_text(
        'prompt_template = "Answer using {{#context#}}"\n',
        encoding="utf-8",
    )

    report = scan_project(str(proj))
    names = [f["anchor_name"] for f in report.trust_tier_findings]
    assert "dataset_id" not in names, f"Generated contract leaked into trust_tier_findings: {report.trust_tier_findings}"
    pt = [f for f in report.trust_tier_findings if f["anchor_name"] == "prompt_template"]
    assert pt and pt[0]["finding_type"] == "UNFENCED_PROMPT_MIXING"
    assert pt[0]["tiers"]["tier3_trusted_tainted"], f"Expected Tier 3 RAG context populated: {pt[0]}"

