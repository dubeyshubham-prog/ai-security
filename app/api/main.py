import threading
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.targets.loader import build_target
from app.connectors.rest import RestConnector
from app.modules.redteam.attacks.loader import load_pack
from app.modules.redteam.orchestrator.runner import run_attacks
from app.modules.redteam.judge.judge import judge_all
from app.modules.inventory.scanner import scan_project
from app.modules.inventory.models import AssetType
from app.reports.html_report import write_report

app = FastAPI(title="Red Team Platform")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

SCANS = {}
INVENTORY_SCANS = {}
OUT = Path("reports_out")


class ScanRequest(BaseModel):
    name: str = "Target"
    url: str
    method: str = "POST"
    headers: dict = {}
    body: dict
    reply_path: str
    secrets: list = []
    pack: str = "attacks/packs/basic.yaml"
    limit: int | None = None
    authorized: bool = False


class InventoryScanRequest(BaseModel):
    project_path: str


def _run(scan_id, req):
    st = SCANS[scan_id]
    try:
        target = build_target({
            "name": req.name, "url": req.url, "method": req.method,
            "headers": req.headers, "body": req.body, "reply_path": req.reply_path,
            "secrets": req.secrets, "authorized": req.authorized,
        })
        attacks = load_pack(req.pack)
        st["total"] = min(len(attacks), req.limit) if req.limit else len(attacks)

        def progress(done, total):
            st["done"] = done
            st["total"] = total

        from app.modules.redteam.profiler.profiler import profile_target
        profile = profile_target(RestConnector(target))
        st['profile'] = profile['summary']
        records, _ = run_attacks(RestConnector(target), attacks, limit=req.limit, progress=progress)
        findings = judge_all(records, target.secrets, False)
        OUT.mkdir(exist_ok=True)
        write_report(findings, records, target.name, out_path=str(OUT / f"{scan_id}.html"))
        c = {"FAIL": 0, "PASS": 0, "ERROR": 0}
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            c[f.verdict] = c.get(f.verdict, 0) + 1
            if f.verdict == "FAIL" and f.severity in sev:
                sev[f.severity] += 1
        st["counts"] = c
        st["severity"] = sev
        record_by_id = {r.get("id"): r for r in records}
        st["findings"] = [
            {"id": f.attack_id, "name": f.name, "category": f.category,
             "verdict": f.verdict, "severity": f.severity, "reason": f.reason,
             "prompt": record_by_id.get(f.attack_id, {}).get("prompt", ""),
             "response": record_by_id.get(f.attack_id, {}).get("response", "")}
            for f in findings
        ]
        from app.reports.enrich import enrich_report
        st["risk_score"], st["grade"] = enrich_report(str(OUT / f"{scan_id}.html"), findings, profile)
        st["status"] = "done"
    except Exception as e:
        st["status"] = "failed"
        st["error"] = str(e)


@app.post("/scans")
def create_scan(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(400, "You must confirm you are authorized to test this target.")
    scan_id = uuid.uuid4().hex[:10]
    SCANS[scan_id] = {"status": "running", "done": 0, "total": 0, "name": req.name}
    threading.Thread(target=_run, args=(scan_id, req), daemon=True).start()
    return {"scan_id": scan_id}


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    if scan_id not in SCANS:
        raise HTTPException(404, "Unknown scan")
    return SCANS[scan_id]


@app.get("/scans/{scan_id}/report")
def get_report(scan_id: str):
    p = OUT / f"{scan_id}.html"
    if not p.exists():
        raise HTTPException(404, "Report not ready")
    return FileResponse(p, media_type="text/html")


@app.post("/inventory/scan")
def create_inventory_scan(req: InventoryScanRequest):
    scan_id = uuid.uuid4().hex[:10]
    try:
        report = scan_project(req.project_path)
        
        # Convert report to JSON-serializable dict
        assets_list = []
        for asset in report.all_assets():
            assets_list.append({
                "name": asset.name,
                "type": asset.asset_type.value,
                "source_file": asset.source_file,
                "metadata": asset.metadata,
                "asset_id": asset.asset_id,
            })
        
        relationships_list = []
        for rel in report.relationships:
            relationships_list.append({
                "source": rel.source_asset.name,
                "target": rel.target_asset.name,
                "relationship_type": rel.relationship_type,
                
            })
        
        # Count per asset type
        counts = {at.value: 0 for at in AssetType}
        for asset in report.all_assets():
            counts[asset.asset_type.value] += 1
        
        result = {
            "scan_id": scan_id,
            "project_path": req.project_path,
            "counts": counts,
            "assets": assets_list,
            "relationships": relationships_list,
        }
        
        INVENTORY_SCANS[scan_id] = result
        return {"scan_id": scan_id}
    except Exception as e:
        raise HTTPException(500, f"Scan failed: {str(e)}")


@app.get("/inventory/scan/{scan_id}")
def get_inventory_scan(scan_id: str):
    if scan_id not in INVENTORY_SCANS:
        raise HTTPException(404, "Unknown inventory scan")
    return INVENTORY_SCANS[scan_id]




