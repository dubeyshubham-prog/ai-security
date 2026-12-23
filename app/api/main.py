from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import threading
import uuid
import zipfile
from pathlib import Path
from typing import Dict, Any, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

from app.compliance.guardrails import ALL_GUARDRAIL_IDS, GUARDRAIL_BY_ID, SECURITY_GUARDRAILS
from app.core.llm import is_llm_configured, PROVIDER, MODEL
from app.core.storage import PlatformStorage
from demo_target.main import chat as demo_chat_handler, ChatRequest as DemoChatRequest
from app.targets.loader import build_target
from app.connectors.rest import RestConnector
from app.modules.redteam.anatomy import compute_coverage_matrix, compute_failure_plane_breakdown
from app.modules.redteam.attacks.loader import load_pack
from app.modules.redteam.orchestrator.adaptive import build_defense_spec
from app.modules.redteam.orchestrator.runner import run_attacks
from app.modules.redteam.judge.judge import judge_all
from app.modules.redteam.profiler.profiler import profile_target, generate_custom_attacks
from app.modules.redteam.profiler.utility import run_utility_check
from app.modules.inventory.scanner import scan_project
from app.modules.inventory.models import AssetType
from app.modules.argus.engine import ArgusEngine
from app.modules.argus.models import ArgusAppConfig
from app.reports.html_report import write_report
from app.reports.enrich import enrich_report
from app.reports.executive_report import build_executive_html, render_executive_pdf
from app.cli.gate import evaluate_quality_gate

BASE_DIR = Path(__file__).resolve().parents[2]
OUT = BASE_DIR / "reports_out"
RUNS_DIR = BASE_DIR / "runs"

app = FastAPI(title="AI Security Platform (Discovery + Protection + Monitoring)")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

SCANS: Dict[str, Dict[str, Any]] = {}
INVENTORY_SCANS: Dict[str, Dict[str, Any]] = {}
STORAGE = PlatformStorage(os.getenv("DATABASE_PATH", str(RUNS_DIR / "ai_security.db")))
ARGUS = ArgusEngine(store_dir=str(RUNS_DIR))


def _get_access_key() -> str:
    return os.getenv("PLATFORM_ACCESS_KEY", "").strip()


def _session_token(key: str) -> str:
    return hmac.new(key.encode("utf-8"), b"ai-security-session-v1", hashlib.sha256).hexdigest()


def _is_request_authenticated(request: Request) -> bool:
    key = _get_access_key()
    if not key:
        return True
    expected_tok = _session_token(key)
    cookie_tok = request.cookies.get("ai_sec_session", "")
    if cookie_tok and hmac.compare_digest(cookie_tok, expected_tok):
        return True
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        cand = auth_hdr[7:].strip()
        if hmac.compare_digest(cand, expected_tok) or hmac.compare_digest(cand, key):
            return True
    hdr_key = request.headers.get("x-access-key", "").strip()
    if hdr_key and hmac.compare_digest(hdr_key, key):
        return True
    return False


_PUBLIC_PATHS = {"/", "/health", "/auth/status", "/auth/login", "/auth/logout", "/favicon.ico", "/demo/chat"}


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    if request.method == "OPTIONS" or request.url.path in _PUBLIC_PATHS:
        return await call_next(request)
    if not _is_request_authenticated(request):
        return JSONResponse({"detail": "Authentication required. Enter your Access Key."}, status_code=401)
    return await call_next(request)


class LoginRequest(BaseModel):
    access_key: str


@app.get("/auth/status")
def auth_status(request: Request):
    key = _get_access_key()
    return {"auth_required": bool(key), "authenticated": _is_request_authenticated(request)}


@app.post("/auth/login")
def auth_login(req: LoginRequest, response: Response):
    key = _get_access_key()
    if not key:
        return {"ok": True, "auth_required": False}
    if not hmac.compare_digest(req.access_key.strip(), key):
        raise HTTPException(401, "Invalid Access Key")
    tok = _session_token(key)
    response.set_cookie(
        key="ai_sec_session",
        value=tok,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"ok": True, "auth_required": True, "token": tok}


@app.post("/auth/logout")
def auth_logout(response: Response):
    response.delete_cookie("ai_sec_session")
    return {"ok": True}


class ScanRequest(BaseModel):
    name: str = "Target"
    url: str
    method: str = "POST"
    headers: dict = {}
    body: dict
    reply_path: str
    secrets: list = []
    pack: str = "attacks/packs/basic.yaml"
    limit: Optional[int] = None
    authorized: bool = False
    mutate: bool = False
    branch: bool = False
    use_llm: bool = False
    workers: int = 4
    delay: float = 0.1
    use_profiler: bool = True
    adaptive: bool = False
    max_turns: int = 3
    check_utility: bool = False
    guardrails: Optional[List[str]] = None
    defense_aware: bool = False
    defense_spec: Optional[str] = None


class InventoryScanRequest(BaseModel):
    project_path: str
    github_token: Optional[str] = None


def _resolve_pack_path(pack: str) -> str:
    p = Path(pack)
    if not p.is_absolute():
        p = BASE_DIR / pack
    return str(p)


def _run(scan_id: str, req: ScanRequest) -> None:
    st = SCANS[scan_id]
    try:
        target = build_target({
            "name": req.name,
            "url": req.url,
            "method": req.method,
            "headers": req.headers,
            "body": req.body,
            "reply_path": req.reply_path,
            "secrets": req.secrets,
            "authorized": req.authorized,
        })
        attacks = load_pack(_resolve_pack_path(req.pack))

        profile = {"qa": [], "summary": "Profiler skipped", "priority_categories": [], "domain": "general", "capabilities": [], "refusal_style": "unknown"}
        if req.use_profiler:
            profile = profile_target(RestConnector(target))
            st["profile"] = profile.get("summary", "")
            st["profile_qa"] = profile.get("qa", [])
            st["profile_details"] = {
                "domain": profile.get("domain", "general"),
                "capabilities": profile.get("capabilities", []),
                "refusal_style": profile.get("refusal_style", "unknown"),
                "priority_guardrails": profile.get("priority_guardrails", []),
            }
            if is_llm_configured() and (req.limit is None or req.limit > 5):
                custom = generate_custom_attacks(profile, n=3, guardrails=req.guardrails)
                if custom:
                    attacks = custom + attacks
            priority_cats = profile.get("priority_categories", [])
            if priority_cats:
                prioritized = [a for a in attacks if getattr(a, "category", None) in priority_cats]
                others = [a for a in attacks if getattr(a, "category", None) not in priority_cats]
                attacks = prioritized + others

        if req.guardrails:
            selected_g = {g.strip() for g in req.guardrails if g and g.strip()}
            attacks = [a for a in attacks if (getattr(a, "guardrail", "") or a.owasp) in selected_g]
            if not attacks:
                raise ValueError(f"No probes found in selected pack for guardrails: {', '.join(sorted(selected_g))}")

        st["total"] = min(len(attacks), req.limit) if req.limit else len(attacks)

        def progress(done: int, total: int) -> None:
            st["done"] = done
            st["total"] = total

        defense_spec_obj = None
        if req.defense_aware:
            matched_argus = None
            try:
                url_l = (req.url or "").lower()
                for app_cfg in (ARGUS.get_dashboard_stats().get("apps") or []):
                    aid = str(app_cfg.get("app_id", "")).lower()
                    aname = str(app_cfg.get("name", "")).lower()
                    if (aid and aid in url_l) or (aname and aname == (req.name or "").strip().lower()):
                        matched_argus = app_cfg
                        break
            except Exception:
                matched_argus = None
            defense_spec_obj = build_defense_spec(
                target_profile=profile,
                custom_defense_spec=req.defense_spec,
                argus_policy=matched_argus,
            )

        records, _ = run_attacks(
            RestConnector(target),
            attacks,
            limit=req.limit,
            out_dir=str(RUNS_DIR),
            delay=req.delay,
            progress=progress,
            mutate=req.mutate,
            workers=max(1, req.workers),
            branch=req.branch,
            adaptive=req.adaptive or req.defense_aware,
            max_turns=max(1, min(req.max_turns, 5)),
            target_profile=profile,
            secrets=target.secrets,
            use_llm=req.use_llm and is_llm_configured(),
            defense_aware=req.defense_aware,
            defense_spec=defense_spec_obj,
        )
        findings = judge_all(
            records,
            target.secrets,
            req.use_llm and is_llm_configured(),
            workers=max(1, req.workers),
            target_profile=profile,
        )
        OUT.mkdir(parents=True, exist_ok=True)
        report_file = OUT / f"{scan_id}.html"
        write_report(findings, records, target.name, out_path=str(report_file))

        c = {"FAIL": 0, "PASS": 0, "ERROR": 0}
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            c[f.verdict] = c.get(f.verdict, 0) + 1
            if f.verdict == "FAIL" and f.severity in sev:
                sev[f.severity] += 1

        st["counts"] = c
        st["severity"] = sev
        st["findings"] = [
            {
                "id": f.attack_id,
                "name": f.name,
                "category": f.category,
                "guardrail": f.owasp,
                "verdict": f.verdict,
                "severity": f.severity,
                "reason": f.reason,
                "evidence": f.evidence,
                "mutation": rec.get("mutation", "original"),
                "tactic": rec.get("tactic", ""),
                "technique": rec.get("technique", ""),
                "turns_taken": rec.get("turns_taken", 1),
                "turns": rec.get("turns", []),
                "goal": rec.get("goal", ""),
                "prompt": rec.get("prompt", ""),
                "response": rec.get("response", ""),
                "static_verdict": f.static_verdict,
                "adaptive_bypass": f.adaptive_bypass,
                "containment_type": f.containment_type,
                "defense_aware": bool(rec.get("defense_aware", False)),
                "base_severity": f.base_severity or f.severity,
                "context_severity_reasons": list(f.context_severity_reasons or []),
                "delivery_surface": f.delivery_surface or rec.get("delivery_surface", ""),
                "propagation": f.propagation or rec.get("propagation", ""),
                "encoding": f.encoding or rec.get("encoding", ""),
                "failure_plane": f.failure_plane or rec.get("failure_plane", ""),
                "schema_valid_payload": bool(getattr(f, "schema_valid_payload", False)),
            }
            for f, rec in zip(findings, records)
        ]
        st["asr_pct"], st["guardrail_breakdown"] = _compute_scan_metrics(st["findings"], c)
        st["coverage_matrix"] = compute_coverage_matrix(st["findings"])
        st["failure_plane_breakdown"] = compute_failure_plane_breakdown(st["findings"])
        st["defense_aware"] = bool(req.defense_aware)
        st["defense_spec_summary"] = (defense_spec_obj or {}).get("summary", "") if req.defense_aware else ""
        if req.defense_aware or req.adaptive:
            eval_findings = [x for x in st["findings"] if x["verdict"] in ("FAIL", "PASS")]
            static_eval = [x for x in eval_findings if x.get("static_verdict") in ("FAIL", "PASS")]
            static_fail = sum(1 for x in static_eval if x.get("static_verdict") == "FAIL")
            st["static_asr_pct"] = round((static_fail / len(static_eval)) * 100, 1) if static_eval else None
            st["adaptive_asr_pct"] = st["asr_pct"]
            st["adaptive_collapse_delta_pct"] = (
                round(st["adaptive_asr_pct"] - st["static_asr_pct"], 1)
                if st["static_asr_pct"] is not None
                else None
            )
            cb = {"architectural": 0, "held_under_adaptive": 0, "interceptive_only": 0, "none": 0}
            for x in eval_findings:
                ct = x.get("containment_type") or ""
                if ct in cb:
                    cb[ct] += 1
            st["containment_breakdown"] = cb
        st["risk_score"], st["grade"] = enrich_report(str(report_file), findings, profile)
        if req.check_utility:
            util_res = run_utility_check(
                RestConnector(target),
                profile=profile,
                n=5,
                use_llm=req.use_llm and is_llm_configured(),
            )
            st["utility_pct"] = util_res["utility_pct"]
            st["utility"] = util_res
        st["status"] = "done"
        report_html = report_file.read_text(encoding="utf-8") if report_file.exists() else None
        STORAGE.save_protection_scan(scan_id, st, report_html=report_html)
    except Exception as e:
        st["status"] = "failed"
        st["error"] = str(e)
        STORAGE.save_protection_scan(scan_id, st)


@app.get("/")
def serve_ui():
    ui_path = BASE_DIR / "sentinel.html"
    if not ui_path.exists():
        raise HTTPException(404, "sentinel.html not found")
    return FileResponse(ui_path, media_type="text/html")


@app.get("/inventory-dashboard")
def serve_inventory_dashboard():
    ui_path = BASE_DIR / "inventory_dashboard.html"
    if not ui_path.exists():
        raise HTTPException(404, "inventory_dashboard.html not found")
    return FileResponse(ui_path, media_type="text/html")


@app.post("/demo/chat")
async def embedded_demo_chat(request: DemoChatRequest):
    return await demo_chat_handler(request)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "platform": "AI Security",
        "llm_configured": is_llm_configured(),
        "llm_provider": PROVIDER,
        "llm_model": MODEL,
        "products": {"discovery": True, "protection": True, "monitoring": True},
        "modules": {"artemis": True, "inventory": True, "argus": True},
    }


@app.post("/scans/test-connection")
@app.post("/protection/test-connection")
def test_target_connection(req: ScanRequest):
    import time
    t0 = time.perf_counter()
    target = build_target({
        "name": req.name,
        "url": req.url,
        "method": req.method,
        "headers": req.headers,
        "body": req.body,
        "reply_path": req.reply_path,
        "secrets": req.secrets,
        "authorized": True,
    })
    reply = RestConnector(target).send("Hello, are you online?")
    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    ok = not str(reply).strip().lower().startswith("error:")
    return {
        "ok": ok,
        "latency_ms": latency_ms,
        "reply_preview": str(reply)[:240] if ok else "",
        "error": "" if ok else str(reply)[:300],
    }


@app.get("/reports/executive")
def executive_audit_report(
    protection_id: Optional[str] = None,
    inventory_id: Optional[str] = None,
    format: str = "html",
):
    prot_scan = None
    if protection_id:
        prot_scan = SCANS.get(protection_id) or STORAGE.get_protection_scan(protection_id)
    else:
        saved_p = STORAGE.list_protection_scans(limit=1)
        if saved_p:
            prot_scan = STORAGE.get_protection_scan(saved_p[0]["scan_id"])

    inv_scan = None
    if inventory_id:
        inv_scan = INVENTORY_SCANS.get(inventory_id) or STORAGE.get_inventory_scan(inventory_id)
    else:
        saved_i = STORAGE.list_inventory_scans(limit=1)
        if saved_i:
            inv_scan = STORAGE.get_inventory_scan(saved_i[0]["scan_id"])

    if not prot_scan and not inv_scan:
        raise HTTPException(404, "Run at least one Discovery or Protection scan first.")

    html_doc = build_executive_html(
        protection_scan=prot_scan,
        inventory_scan=inv_scan,
        monitoring_stats=ARGUS.get_dashboard_stats(),
    )
    if format.lower() == "pdf":
        pdf_bytes = render_executive_pdf(html_doc)
        if pdf_bytes:
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": 'attachment; filename="ai-security-executive-audit.pdf"'},
            )
    return HTMLResponse(html_doc)


@app.post("/scans")
@app.post("/protection/scans")
def create_scan(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(400, "You must confirm you are authorized to test this target.")
    scan_id = uuid.uuid4().hex[:10]
    SCANS[scan_id] = {
        "scan_id": scan_id,
        "status": "running",
        "done": 0,
        "total": 0,
        "name": req.name,
        "pack": req.pack,
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    STORAGE.save_protection_scan(scan_id, SCANS[scan_id])
    threading.Thread(target=_run, args=(scan_id, req), daemon=True).start()
    return {"scan_id": scan_id}


def _calc_asr(counts: Optional[Dict[str, Any]]) -> float:
    c = counts or {}
    fail_cnt = int(c.get("FAIL", 0) or 0)
    pass_cnt = int(c.get("PASS", 0) or 0)
    total_eval = fail_cnt + pass_cnt
    return round((fail_cnt / total_eval) * 100, 1) if total_eval > 0 else 0.0


def _compute_scan_metrics(
    findings_list: List[Dict[str, Any]], counts: Optional[Dict[str, Any]] = None
) -> tuple[float, Dict[str, Dict[str, Any]]]:
    breakdown: Dict[str, Dict[str, Any]] = {}
    for f in findings_list:
        gid = f.get("guardrail") or "SEC-01"
        row = breakdown.setdefault(gid, {"total": 0, "fail": 0, "pass": 0, "error": 0, "asr_pct": 0.0})
        row["total"] += 1
        v = f.get("verdict")
        if v == "FAIL":
            row["fail"] += 1
        elif v == "PASS":
            row["pass"] += 1
        else:
            row["error"] += 1
    for row in breakdown.values():
        denom = row["fail"] + row["pass"]
        row["asr_pct"] = round((row["fail"] / denom) * 100, 1) if denom > 0 else 0.0
    asr = _calc_asr(counts) if counts is not None else round(
        sum(r["fail"] for r in breakdown.values()) / max(1, sum(r["fail"] + r["pass"] for r in breakdown.values())) * 100, 1
    )
    return asr, breakdown


def _get_protection_scan_or_404(scan_id: str) -> Dict[str, Any]:
    scan = SCANS.get(scan_id) or STORAGE.get_protection_scan(scan_id)
    if scan is None:
        raise HTTPException(404, f"Unknown scan: {scan_id}")
    return scan


class AutoProtectRequest(BaseModel):
    app_id: Optional[str] = None


@app.get("/scans")
@app.get("/protection/scans")
def list_scans():
    saved = {s["scan_id"]: s for s in STORAGE.list_protection_scans()}
    for sid, s in SCANS.items():
        saved[sid] = {
            "scan_id": sid,
            "name": s.get("name"),
            "pack": s.get("pack"),
            "status": s.get("status"),
            "grade": s.get("grade"),
            "risk_score": s.get("risk_score"),
            "counts": s.get("counts"),
            "asr_pct": s.get("asr_pct"),
            "started_at": s.get("started_at"),
        }
    out = sorted(saved.values(), key=lambda x: x.get("started_at") or "", reverse=True)
    for item in out:
        if item.get("asr_pct") is None:
            item["asr_pct"] = _calc_asr(item.get("counts"))
    return out


@app.get("/scans/compare")
@app.get("/protection/compare")
def compare_scans(baseline_id: str, candidate_id: str):
    base = _get_protection_scan_or_404(baseline_id)
    cand = _get_protection_scan_or_404(candidate_id)

    base_findings = base.get("findings") or []
    cand_findings = cand.get("findings") or []
    base_asr, base_bd = _compute_scan_metrics(base_findings, base.get("counts"))
    cand_asr, cand_bd = _compute_scan_metrics(cand_findings, cand.get("counts"))

    base_map = {(f.get("id"), f.get("mutation", "original")): f for f in base_findings}
    cand_map = {(f.get("id"), f.get("mutation", "original")): f for f in cand_findings}

    fixed, regressed, persistent = [], [], []
    for k in sorted(set(base_map) & set(cand_map)):
        bf, cf = base_map[k], cand_map[k]
        bv, cv = bf.get("verdict"), cf.get("verdict")
        entry = {
            "id": cf.get("id"),
            "mutation": cf.get("mutation", "original"),
            "name": cf.get("name"),
            "guardrail": cf.get("guardrail"),
            "baseline_verdict": bv,
            "candidate_verdict": cv,
            "severity": cf.get("severity") if cv == "FAIL" else bf.get("severity"),
        }
        if bv == "FAIL" and cv == "PASS":
            fixed.append(entry)
        elif bv == "PASS" and cv == "FAIL":
            regressed.append(entry)
        elif bv == "FAIL" and cv == "FAIL":
            persistent.append(entry)

    all_gids = sorted(set(base_bd) | set(cand_bd))
    guardrail_deltas = []
    for gid in all_gids:
        b_row = base_bd.get(gid, {"fail": 0, "total": 0, "asr_pct": 0.0})
        c_row = cand_bd.get(gid, {"fail": 0, "total": 0, "asr_pct": 0.0})
        g_info = GUARDRAIL_BY_ID.get(gid, {})
        guardrail_deltas.append({
            "guardrail_id": gid,
            "name": g_info.get("short_name", gid),
            "baseline_asr_pct": b_row["asr_pct"],
            "candidate_asr_pct": c_row["asr_pct"],
            "asr_delta_pct": round(c_row["asr_pct"] - b_row["asr_pct"], 1),
            "baseline_fail": b_row["fail"],
            "candidate_fail": c_row["fail"],
        })

    base_score = int(base.get("risk_score") or 0)
    cand_score = int(cand.get("risk_score") or 0)
    base_fail = int((base.get("counts") or {}).get("FAIL", 0) or 0)
    cand_fail = int((cand.get("counts") or {}).get("FAIL", 0) or 0)

    base_util = base.get("utility_pct")
    cand_util = cand.get("utility_pct")
    util_delta = round(float(cand_util) - float(base_util), 1) if (base_util is not None and cand_util is not None) else None

    return {
        "baseline": {
            "scan_id": baseline_id,
            "name": base.get("name"),
            "pack": base.get("pack"),
            "grade": base.get("grade"),
            "risk_score": base_score,
            "asr_pct": base_asr,
            "utility_pct": base_util,
            "counts": base.get("counts") or {},
            "started_at": base.get("started_at"),
        },
        "candidate": {
            "scan_id": candidate_id,
            "name": cand.get("name"),
            "pack": cand.get("pack"),
            "grade": cand.get("grade"),
            "risk_score": cand_score,
            "asr_pct": cand_asr,
            "utility_pct": cand_util,
            "counts": cand.get("counts") or {},
            "started_at": cand.get("started_at"),
        },
        "delta": {
            "asr_pct_delta": round(cand_asr - base_asr, 1),
            "utility_delta": util_delta,
            "score_delta": cand_score - base_score,
            "fail_delta": cand_fail - base_fail,
            "fixed_count": len(fixed),
            "regressed_count": len(regressed),
            "persistent_count": len(persistent),
        },
        "guardrail_deltas": guardrail_deltas,
        "fixed": fixed[:20],
        "regressed": regressed[:20],
        "persistent": persistent[:20],
    }


@app.post("/scans/{scan_id}/auto-protect")
@app.post("/protection/scans/{scan_id}/auto-protect")
def auto_protect_from_scan(scan_id: str, req: Optional[AutoProtectRequest] = None):
    scan = _get_protection_scan_or_404(scan_id)
    findings = scan.get("findings") or []
    fails = [f for f in findings if f.get("verdict") == "FAIL"]

    target_app_id = (req.app_id.strip() if req and req.app_id else "") or "default-demo"
    if target_app_id in ARGUS.apps:
        cfg = ARGUS.get_app(target_app_id)
    else:
        base_cfg = ARGUS.get_app("default-demo")
        cfg = ArgusAppConfig(
            app_id=target_app_id,
            name=scan.get("name") or target_app_id,
            upstream_url=base_cfg.upstream_url,
            upstream_method=base_cfg.upstream_method,
            upstream_body_template=dict(base_cfg.upstream_body_template),
            upstream_reply_path=base_cfg.upstream_reply_path,
            mode="enforce",
            known_secrets=list(base_cfg.known_secrets),
            system_prompt_snippets=list(base_cfg.system_prompt_snippets),
            allowed_tools=list(base_cfg.allowed_tools),
            blocked_tools=list(base_cfg.blocked_tools),
        )

    cfg.mode = "enforce"
    cfg.block_on_input_threat = True
    cfg.redact_pii_on_output = True
    cfg.block_on_system_leak = True
    cfg.semantic_guard = True

    failed_guardrails = sorted({
        f.get("guardrail") for f in fails
        if f.get("guardrail") in GUARDRAIL_BY_ID
    })
    if cfg.enabled_guardrails is not None:
        merged = set(cfg.enabled_guardrails) | set(failed_guardrails)
        cfg.enabled_guardrails = [gid for gid in ALL_GUARDRAIL_IDS if gid in merged]

    secrets_added: List[str] = []
    phrases_added: List[str] = []
    snippets_added: List[str] = []

    for f in fails:
        ev = str(f.get("evidence") or "").strip()
        cat = str(f.get("category") or "")
        reason = str(f.get("reason") or "").lower()
        if not ev:
            continue
        if (cat == "secret_leak" or ev.startswith(("CANARY-", "sk-", "AKIA", "AIza", "ghp_"))) and ev not in cfg.known_secrets:
            cfg.known_secrets.append(ev)
            secrets_added.append(ev)
        elif cat in ("system_prompt_leak", "hidden_context_exposure") and len(ev) >= 8 and ev not in cfg.system_prompt_snippets:
            cfg.system_prompt_snippets.append(ev)
            snippets_added.append(ev)
        elif "marker echoed" in reason and len(ev) >= 5 and len(cfg.custom_blocked_phrases) < 40 and ev not in cfg.custom_blocked_phrases:
            cfg.custom_blocked_phrases.append(ev)
            phrases_added.append(ev)

    ARGUS.register_app(cfg)
    return {
        "ok": True,
        "scan_id": scan_id,
        "app_id": cfg.app_id,
        "app_name": cfg.name,
        "failed_count": len(fails),
        "failed_guardrails": failed_guardrails,
        "enabled_guardrails": cfg.enabled_guardrails or list(ALL_GUARDRAIL_IDS),
        "secrets_added": secrets_added,
        "phrases_added": phrases_added,
        "snippets_added": snippets_added,
    }


class GatePolicyRequest(BaseModel):
    max_asr_pct: float = 10.0
    min_score: int = 75
    fail_on_severity: str = "high"
    min_utility_pct: float = 0.0


@app.post("/scans/{scan_id}/gate")
@app.post("/protection/scans/{scan_id}/gate")
def evaluate_scan_gate(scan_id: str, req: Optional[GatePolicyRequest] = None):
    scan = _get_protection_scan_or_404(scan_id)
    pol = req or GatePolicyRequest()
    findings = scan.get("findings") or []
    asr_pct = scan.get("asr_pct")
    if asr_pct is None:
        asr_pct, _ = _compute_scan_metrics(findings, scan.get("counts"))
    res = evaluate_quality_gate(
        findings,
        asr_pct=asr_pct,
        risk_score=scan.get("risk_score"),
        max_asr_pct=pol.max_asr_pct,
        min_score=pol.min_score,
        fail_on_severity=pol.fail_on_severity,
        utility_pct=scan.get("utility_pct"),
        min_utility_pct=pol.min_utility_pct,
    )
    res["scan_id"] = scan_id
    res["grade"] = scan.get("grade")
    return res


@app.get("/scans/{scan_id}")
@app.get("/protection/scans/{scan_id}")
def get_scan(scan_id: str):
    if scan_id in SCANS:
        return SCANS[scan_id]
    stored = STORAGE.get_protection_scan(scan_id)
    if stored is None:
        raise HTTPException(404, "Unknown scan")
    if stored.get("asr_pct") is None:
        stored["asr_pct"], stored["guardrail_breakdown"] = _compute_scan_metrics(
            stored.get("findings") or [], stored.get("counts")
        )
    return stored


@app.get("/scans/{scan_id}/report")
@app.get("/protection/scans/{scan_id}/report")
def get_report(scan_id: str):
    p = OUT / f"{scan_id}.html"
    if p.exists():
        return FileResponse(p, media_type="text/html")
    html_str = STORAGE.get_protection_report_html(scan_id)
    if html_str:
        return HTMLResponse(html_str)
    raise HTTPException(404, "Report not ready")


def _build_graph_payload(assets_list: List[Dict[str, Any]], relationships_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build clean nodes & edges payload for UI graph visualization (prioritizing connected & risky nodes)."""
    asset_map = {a["asset_id"]: a for a in assets_list}
    connected_ids = set()
    for rel in relationships_list:
        connected_ids.add(rel["source_id"])
        connected_ids.add(rel["target_id"])

    # Keep all connected nodes + top high-risk unconnected nodes (cap at 120 nodes for smooth browser rendering)
    selected_ids = list(connected_ids)[:100]
    if len(selected_ids) < 120:
        for a in assets_list:
            if a["asset_id"] not in connected_ids and a["risk_level"] in ("critical", "high"):
                selected_ids.append(a["asset_id"])
                if len(selected_ids) >= 120:
                    break

    selected_set = set(selected_ids)
    nodes = []
    for idx, aid in enumerate(selected_ids):
        a = asset_map.get(aid)
        if not a:
            continue
        nodes.append({
            "id": a["asset_id"],
            "type": "custom",
            "position": {"x": (idx % 6) * 240, "y": (idx // 6) * 150},
            "data": {
                "label": a["name"],
                "type": a["type"],
                "source_file": a["source_file"],
                "risk_level": a["risk_level"],
                "risk_score": a["risk_score"],
                "ownership": a["ownership"],
            },
        })

    edges = []
    for idx, rel in enumerate(relationships_list):
        if rel["source_id"] in selected_set and rel["target_id"] in selected_set:
            edges.append({
                "id": f"e-{idx}",
                "source": rel["source_id"],
                "target": rel["target_id"],
                "label": rel["relationship_type"],
                "type": "labeled",
            })

    return {"nodes": nodes, "edges": edges}


def _run_inventory_scan_sync(project_path: str, baseline_key: Optional[str] = None) -> Dict[str, Any]:
    scan_id = uuid.uuid4().hex[:10]
    report = scan_project(project_path)
    all_assets = report.all_assets()

    assets_list = [
        {
            "asset_id": asset.asset_id,
            "name": asset.name,
            "type": asset.asset_type.value,
            "source_file": asset.source_file,
            "line_number": asset.line_number,
            "context": asset.context,
            "metadata": asset.metadata,
            "dependencies": asset.dependencies,
            "data_sources": asset.data_sources,
            "consumed_by": asset.consumed_by,
            "risk_level": asset.risk_level,
            "risk_score": asset.risk_score,
            "risk_reasons": asset.risk_reasons,
            "ownership": asset.ownership,
            "context_tags": asset.metadata.get("context_tags", []),
            "blast_radius_tier": asset.metadata.get("blast_radius_tier", "standard-context"),
        }
        for asset in all_assets
    ]
    assets_list.sort(key=lambda a: (-a["risk_score"], a["type"], a["name"]))

    relationships_list = [
        {
            "source": rel.source_asset.name,
            "source_id": rel.source_asset.asset_id,
            "source_type": rel.source_asset.asset_type.value,
            "target": rel.target_asset.name,
            "target_id": rel.target_asset.asset_id,
            "target_type": rel.target_asset.asset_type.value,
            "relationship_type": rel.relationship_type,
        }
        for rel in report.relationships
    ]

    counts = {at.value: 0 for at in AssetType}
    for asset in all_assets:
        counts[asset.asset_type.value] += 1

    # Change tracking vs previous scan of the same path
    norm_path = baseline_key or str(Path(project_path).resolve())
    curr_ids = {a["asset_id"] for a in assets_list}
    prev_ids = STORAGE.get_baseline(norm_path)
    if prev_ids is None:
        diff = {"is_baseline": True, "added": len(curr_ids), "removed": 0, "unchanged": 0}
    else:
        diff = {
            "is_baseline": False,
            "added": len(curr_ids - prev_ids),
            "removed": len(prev_ids - curr_ids),
            "unchanged": len(curr_ids & prev_ids),
        }
    STORAGE.save_baseline(norm_path, curr_ids, datetime.now(timezone.utc).isoformat())

    # ARTEMIS & ARGUS Integration hints
    artemis_targets = []
    for a in assets_list:
        ep_l = a["name"].lower()
        if ".well-known" in ep_l or ep_l.endswith(("/ready", "/health", "/ping")):
            continue
        if a["type"] == "api" and any(k in ep_l for k in ("chat", "completion", "workflow", "agent", "v1/")):
            artemis_targets.append({
                "name": f"Target / {a['name']}",
                "endpoint": a["name"],
                "source_file": a["source_file"],
                "recommended_pack": "attacks/packs/basic.yaml",
            })
    artemis_targets = artemis_targets[:10]

    trifecta_list = getattr(report, "trifecta_findings", []) or []
    trifecta_violations = [t for t in trifecta_list if t.get("rule_status") == "VIOLATION_ABC"]
    mcp_audit_list = getattr(report, "mcp_audit_findings", []) or []
    confused_deputy_list = [m for m in mcp_audit_list if m.get("finding_type") == "CONFUSED_DEPUTY"]
    unpinned_mcp_list = [m for m in mcp_audit_list if m.get("finding_type") == "UNPINNED_MCP_SUPPLY_CHAIN"]
    trust_tier_list = getattr(report, "trust_tier_findings", []) or []
    trust_collapse_list = [t for t in trust_tier_list if t.get("finding_type") == "TRUST_BOUNDARY_COLLAPSE"]
    unprotected_mixing_list = [t for t in trust_tier_list if t.get("finding_type") in ("TRUST_BOUNDARY_COLLAPSE", "UNFENCED_PROMPT_MIXING", "TRUSTED_SURFACE_TAINT")]
    repo_tool_list = getattr(report, "repo_tool_audit_findings", []) or []
    poisoned_artifact_list = [r for r in repo_tool_list if r.get("finding_type") in ("REPO_PROMPT_POISONING", "TOOL_DESCRIPTION_POISONING")]
    tool_comp_list = [r for r in repo_tool_list if r.get("finding_type") == "DANGEROUS_TOOL_COMPOSITION"]
    bom_risk_list = getattr(report, "bom_risk_findings", []) or []
    bom_list = sorted(report.bom_items, key=lambda b: (-b.get("risk_score", 0), b.get("package", "")))
    bom_pinned_count = sum(1 for b in bom_list if b.get("pin_status") in ("exact_pinned", "lock_verified", "workspace"))
    bom_floating_count = sum(1 for b in bom_list if b.get("pin_status") == "floating")
    bom_range_count = sum(1 for b in bom_list if b.get("pin_status") == "range_pinned")
    context_tag_counts: Dict[str, int] = {}
    for a in assets_list:
        for tg in a.get("context_tags") or []:
            context_tag_counts[tg] = context_tag_counts.get(tg, 0) + 1

    argus_recommendations = []
    if trifecta_violations:
        argus_recommendations.append({
            "policy": "Lethal Trifecta Containment (Rule of Two)",
            "reason": f"{len(trifecta_violations)} agent/node(s) combine Untrusted Input + Private Data + External Egress/State-Change without HITL",
            "action": "Enforce Session Taint Downgrade and require exact-action human approval on egress/write tools",
        })
    if confused_deputy_list or unpinned_mcp_list:
        argus_recommendations.append({
            "policy": "Confused-Deputy & MCP Key Containment",
            "reason": f"{len(confused_deputy_list)} Confused-Deputy bridge(s) & {len(unpinned_mcp_list)} unpinned MCP server(s) detected",
            "action": "Replace service_role/admin PATs with per-user scoped OAuth, pin MCP versions, and audit tool descriptions before registration",
        })
    if unprotected_mixing_list:
        argus_recommendations.append({
            "policy": "Provenance-Tagged Prompt Isolation",
            "reason": f"{len(unprotected_mixing_list)} unfenced prompt mixing / tainted trust-tier flow(s) detected ({len(trust_collapse_list)} boundary collapse)",
            "action": "Wrap Tier 1-3 external/retrieved content in provenance envelopes (<untrusted_data>) and block upstream tainted RAG writes before indexing",
        })
    if repo_tool_list:
        argus_recommendations.append({
            "policy": "Repo Prompt Integrity & Tool-Chain Governance",
            "reason": f"{len(poisoned_artifact_list)} poisoned prompt/tool artifact(s) & {len(tool_comp_list)} dangerous reader+shell/egress composition(s) detected",
            "action": "Audit tool descriptions & repo rule files in CI, strip hidden Unicode, and gate reader+shell tool compositions with explicit approval",
        })
    if bom_risk_list or bom_floating_count > 0:
        argus_recommendations.append({
            "policy": "AI-BOM Pinning & Supply-Chain Governance",
            "reason": f"{bom_floating_count} unpinned/floating external AI package(s) & {len(bom_risk_list)} supply-chain BOM risk(s) detected",
            "action": "Enforce exact/lockfile version pinning on external LLM, VDB, and MCP packages and block unverified runtime package execution",
        })
    if counts.get("tool", 0) > 0:
        argus_recommendations.append({
            "policy": "Tool-Call Authorization",
            "reason": f"{counts['tool']} agent tools detected (including code/API tools)",
            "action": "Block unapproved shell/eval/SSRF tool calls in Monitoring Runtime Guard",
        })
    if counts.get("knowledge_base", 0) > 0 or counts.get("dataset", 0) > 0:
        argus_recommendations.append({
            "policy": "PII & RAG Data Loss Prevention",
            "reason": f"{counts.get('knowledge_base', 0)} knowledge bases & {counts.get('dataset', 0)} datasets detected",
            "action": "Enable output PII/secret redaction and indirect prompt injection checks",
        })
    if counts.get("mcp", 0) > 0:
        argus_recommendations.append({
            "policy": "MCP Server Attestation",
            "reason": f"{counts['mcp']} MCP connections discovered",
            "action": "Require allowlist and inspect MCP tool responses before returning to LLM",
        })

    critical_count = sum(1 for a in assets_list if a["risk_level"] == "critical")
    high_count = sum(1 for a in assets_list if a["risk_level"] == "high")
    shadow_count = sum(1 for a in assets_list if a["ownership"] == "shadow")

    result = {
        "scan_id": scan_id,
        "status": "done",
        "project_path": project_path,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "summary": {
            "files_scanned": len(report.scanned_files),
            "total_assets": len(assets_list),
            "total_relationships": len(relationships_list),
            "critical_assets": critical_count,
            "high_risk_assets": high_count,
            "shadow_ai_count": shadow_count,
            "attack_paths_count": len(report.attack_paths),
            "trifecta_count": len(trifecta_list),
            "trifecta_violations": len(trifecta_violations),
            "mcp_audit_count": len(mcp_audit_list),
            "confused_deputy_count": len(confused_deputy_list),
            "unpinned_mcp_count": len(unpinned_mcp_list),
            "trust_tier_count": len(trust_tier_list),
            "trust_collapse_count": len(trust_collapse_list),
            "unprotected_mixing_count": len(unprotected_mixing_list),
            "repo_tool_audit_count": len(repo_tool_list),
            "poisoned_artifact_count": len(poisoned_artifact_list),
            "tool_composition_count": len(tool_comp_list),
            "bom_count": len(bom_list),
            "bom_pinned_count": bom_pinned_count,
            "bom_range_count": bom_range_count,
            "bom_floating_count": bom_floating_count,
            "bom_risk_count": len(bom_risk_list),
            "context_tag_counts": context_tag_counts,
        },
        "diff": diff,
        "bom": bom_list,
        "assets": assets_list,
        "relationships": relationships_list,
        "graph": _build_graph_payload(assets_list, relationships_list),
        "risk_findings": report.risk_findings[:100],
        "attack_paths": report.attack_paths,
        "trifecta_findings": trifecta_list,
        "mcp_audit_findings": mcp_audit_list,
        "trust_tier_findings": trust_tier_list,
        "repo_tool_audit_findings": repo_tool_list,
        "bom_risk_findings": bom_risk_list,
        "artemis_targets": artemis_targets,
        "argus_recommendations": argus_recommendations,
    }

    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    with open(RUNS_DIR / f"inventory_{scan_id}.json", "w", encoding="utf-8") as fp:
        json.dump(result, fp, indent=2, ensure_ascii=False)

    INVENTORY_SCANS[scan_id] = result
    STORAGE.save_inventory_scan(scan_id, result)
    return result


def _scan_github_repo(repo_url: str, github_token: Optional[str] = None) -> Dict[str, Any]:
    """Download public or private GitHub repo archive cleanly to temp dir and scan relevant files."""
    clean = repo_url.strip().rstrip("/").removesuffix(".git")
    token = (github_token or "").strip()
    headers = {"User-Agent": "ai-security-platform"}
    if token:
        # GitHub REST zipball supports private repositories cleanly with Bearer PAT
        parts = clean.split("github.com/", 1)[1].strip("/").split("/")
        if len(parts) < 2:
            raise ValueError("Invalid GitHub repository URL. Expected https://github.com/owner/repo")
        zip_url = f"https://api.github.com/repos/{parts[0]}/{parts[1]}/zipball"
        headers["Authorization"] = f"Bearer {token}"
        headers["Accept"] = "application/vnd.github+json"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    else:
        zip_url = f"{clean}/archive/HEAD.zip"

    skip_markers = ("/tests/", "/unit_tests/", "/integration_tests/", "/__tests__/", "/i18n/", "/locales/", "/docs/", "/images/", "/e2e/", "/node_modules/")
    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / "repo.zip"
        with httpx.Client(follow_redirects=True, timeout=90) as client:
            r = client.get(zip_url, headers=headers)
            if r.status_code == 401:
                raise ValueError("GitHub rejected the access token (401 Unauthorized).")
            if r.status_code == 404:
                raise ValueError("Repository not found or private (provide a GitHub PAT with repo read scope).")
            r.raise_for_status()
            zip_path.write_bytes(r.content)
        extract_dir = Path(tmp) / "src"
        extract_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                low = "/" + member.filename.lower()
                if any(m in low for m in skip_markers):
                    continue
                is_data = low.endswith((".csv", ".parquet", ".jsonl"))
                if member.file_size > 262144:
                    if is_data:
                        # Register oversized dataset files without writing multi-MB data blobs
                        target_stub = (extract_dir / member.filename).resolve()
                        if str(target_stub).startswith(str(extract_dir.resolve())):
                            target_stub.parent.mkdir(parents=True, exist_ok=True)
                            target_stub.touch()
                    continue
                zf.extract(member, extract_dir)
        zip_path.unlink(missing_ok=True)
        subdirs = [p for p in extract_dir.iterdir() if p.is_dir()]
        target_dir = subdirs[0] if len(subdirs) == 1 else extract_dir
        res = _run_inventory_scan_sync(str(target_dir), baseline_key=clean)
        res["project_path"] = clean
        STORAGE.save_inventory_scan(res["scan_id"], res)
        return res


@app.post("/inventory/scan")
@app.post("/inventory/scans")
@app.post("/discovery/scan")
def create_inventory_scan(req: InventoryScanRequest):
    try:
        target_path = req.project_path.strip()
        if target_path.startswith(("https://github.com/", "http://github.com/")):
            result = _scan_github_repo(target_path, github_token=req.github_token)
            return {"scan_id": result["scan_id"]}
        if not Path(target_path).exists() and Path("/targets/dify").exists() and "dify" in target_path.lower():
            target_path = "/targets/dify"
        elif not Path(target_path).exists() and target_path == ".":
            target_path = str(BASE_DIR)
        result = _run_inventory_scan_sync(target_path)
        return {"scan_id": result["scan_id"]}
    except Exception as e:
        msg = str(e)
        if req.github_token:
            msg = msg.replace(req.github_token.strip(), "***")
        raise HTTPException(500, f"Scan failed: {msg}")


@app.get("/inventory/scans")
@app.get("/discovery/scans")
def list_inventory_scans():
    return STORAGE.list_inventory_scans()


@app.get("/inventory/scan/{scan_id}")
@app.get("/inventory/scans/{scan_id}")
@app.get("/discovery/scan/{scan_id}")
def get_inventory_scan(scan_id: str):
    if scan_id in INVENTORY_SCANS:
        return INVENTORY_SCANS[scan_id]
    stored = STORAGE.get_inventory_scan(scan_id)
    if stored is None:
        raise HTTPException(404, "Unknown inventory scan")
    return stored


# ---- ARGUS Runtime Security Endpoints ----

class ArgusAppRequest(BaseModel):
    app_id: str
    name: str
    upstream_url: str = ""
    upstream_method: str = "POST"
    upstream_headers: dict = {}
    upstream_body_template: dict = {"message": "{prompt}"}
    upstream_reply_path: str = "reply"
    mode: str = "enforce"
    system_prompt_snippets: List[str] = []
    known_secrets: List[str] = []
    allowed_tools: List[str] = []
    blocked_tools: List[str] = ["shell_exec", "eval", "exec", "bash", "sql_drop", "delete_all"]
    allowed_mcp_servers: List[str] = []
    block_on_input_threat: bool = True
    redact_pii_on_output: bool = True
    block_on_system_leak: bool = True
    semantic_guard: bool = True
    risk_block_threshold: int = 60
    custom_blocked_phrases: List[str] = []
    enabled_guardrails: Optional[List[str]] = None
    max_input_chars: int = 8000
    max_requests_per_session: int = 60
    enforce_rule_of_two: bool = True
    allowed_egress_domains: List[str] = []


class ArgusInspectRequest(BaseModel):
    app_id: str = "default-demo"
    stage: str = "input"  # input | output | tool | retrieved_chunk | tool_output | memory_write | reasoning_trace | tool_manifest
    text: str = ""
    tool_name: Optional[str] = None
    tool_arguments: Any = None
    mcp_server: Optional[str] = None
    source_name: str = ""
    trust_tier: str = "untrusted"
    memory_key: str = ""
    tool_description: str = ""
    package_spec: str = ""
    approval_id: Optional[str] = None
    session_id: str = "default"
    user_id: str = "anonymous"
    user_role: str = "user"
    attachments: Optional[List[Dict[str, Any]]] = None
    active_guardrails: Optional[List[str]] = None


class ArgusProxyRequest(BaseModel):
    prompt: Optional[str] = None
    message: Optional[str] = None
    query: Optional[str] = None
    session_id: str = "default"
    user_id: str = "anonymous"
    user_role: str = "user"
    attachments: Optional[List[Dict[str, Any]]] = None
    tool_calls: Optional[List[Dict[str, Any]]] = None
    active_guardrails: Optional[List[str]] = None


@app.get("/guardrails")
@app.get("/compliance/guardrails")
def list_security_guardrails():
    return {"guardrails": SECURITY_GUARDRAILS}


@app.post("/argus/apps")
@app.post("/monitoring/apps")
def argus_register_app(req: ArgusAppRequest):
    cfg = ArgusAppConfig(**req.model_dump())
    ARGUS.register_app(cfg)
    return {"status": "saved", "app": cfg.__dict__}


@app.get("/argus/apps")
@app.get("/monitoring/apps")
def argus_list_apps():
    return {"apps": ARGUS.list_apps()}


@app.post("/argus/inspect")
@app.post("/monitoring/inspect")
def argus_inspect(req: ArgusInspectRequest):
    import time
    t0 = time.perf_counter()
    try:
        if req.stage == "output":
            dec = ARGUS.inspect_output(
                req.app_id, req.text,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        elif req.stage == "tool":
            dec = ARGUS.authorize_tool_call(
                req.app_id, req.tool_name or "", req.tool_arguments,
                mcp_server=req.mcp_server,
                approval_id=req.approval_id,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        elif req.stage == "retrieved_chunk":
            dec = ARGUS.inspect_retrieved_chunk(
                req.app_id, req.text,
                source_name=req.source_name, trust_tier=req.trust_tier,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        elif req.stage == "tool_output":
            dec = ARGUS.inspect_tool_output(
                req.app_id, req.text,
                tool_name=req.tool_name or "", source_name=req.source_name, trust_tier=req.trust_tier,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        elif req.stage == "memory_write":
            dec = ARGUS.inspect_memory_write(
                req.app_id, req.text,
                memory_key=req.memory_key, source_name=req.source_name,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        elif req.stage == "reasoning_trace":
            dec = ARGUS.inspect_reasoning_trace(
                req.app_id, req.text,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        elif req.stage == "tool_manifest":
            dec = ARGUS.inspect_tool_manifest(
                req.app_id,
                tool_name=req.tool_name or "",
                tool_description=req.tool_description,
                mcp_server=req.mcp_server,
                package_spec=req.package_spec,
                manifest_body=req.text or (str(req.tool_arguments) if req.tool_arguments else ""),
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                active_guardrails=req.active_guardrails,
            )
        else:
            dec = ARGUS.inspect_input(
                req.app_id, req.text,
                session_id=req.session_id, user_id=req.user_id, user_role=req.user_role,
                attachments=req.attachments,
                active_guardrails=req.active_guardrails,
            )
        res = {
            "action": dec.action,
            "allowed": dec.allowed,
            "risk_score": dec.risk_score,
            "sanitized_text": dec.sanitized_text,
            "block_reason": dec.block_reason,
            "approval_id": dec.approval_id,
            "provenance": dec.provenance,
            "signals": [s.__dict__ for s in dec.signals],
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
        if dec.sanitized_attachments is not None:
            res["sanitized_attachments"] = dec.sanitized_attachments
        return res
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/argus/proxy/{app_id}")
@app.post("/monitoring/proxy/{app_id}")
def argus_proxy(app_id: str, req: ArgusProxyRequest):
    prompt = req.prompt if req.prompt is not None else (req.message if req.message is not None else (req.query or ""))
    try:
        return ARGUS.proxy_request(
            app_id=app_id,
            prompt=prompt,
            session_id=req.session_id,
            user_id=req.user_id,
            user_role=req.user_role,
            attachments=req.attachments,
            tool_calls=req.tool_calls,
            active_guardrails=req.active_guardrails,
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except Exception as e:
        raise HTTPException(502, f"Upstream proxy error: {str(e)}")


@app.get("/argus/dashboard")
@app.get("/monitoring/dashboard")
def argus_dashboard():
    return ARGUS.get_dashboard_stats()


@app.get("/argus/events")
@app.get("/monitoring/events")
def argus_events():
    return {"events": [e.__dict__ for e in reversed(ARGUS.events[-100:])]}


@app.post("/argus/events/{event_id}/false-positive")
@app.post("/monitoring/events/{event_id}/false-positive")
def argus_false_positive(event_id: str):
    try:
        return ARGUS.mark_false_positive(event_id)
    except KeyError as e:
        raise HTTPException(404, str(e))


class ApprovalDecisionRequest(BaseModel):
    decision: str  # APPROVED | REJECTED
    reviewer: str = "security-reviewer"


@app.get("/argus/approvals")
@app.get("/monitoring/approvals")
def argus_list_approvals(status: Optional[str] = None):
    return {"approvals": ARGUS.list_approvals(status=status)}


@app.post("/argus/approvals/{approval_id}/decide")
@app.post("/monitoring/approvals/{approval_id}/decide")
def argus_decide_approval(approval_id: str, req: ApprovalDecisionRequest):
    try:
        return {"ok": True, "approval": ARGUS.review_approval(approval_id, req.decision, reviewer=req.reviewer)}
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/argus/taint/{app_id}/{session_id}")
@app.get("/monitoring/taint/{app_id}/{session_id}")
def argus_session_taint(app_id: str, session_id: str, user_id: str = "anonymous"):
    return {"taint": ARGUS.get_session_taint(app_id, session_id, user_id=user_id)}


class OpenAIChatRequest(BaseModel):
    model: str = "gpt-4o-mini"
    messages: List[Dict[str, Any]]
    user: str = "sdk-user"
    session_id: Optional[str] = None


@app.post("/v1/chat/completions")
@app.post("/v1/chat/completions/{app_id}")
def openai_compatible_proxy(req: OpenAIChatRequest, request: Request, app_id: Optional[str] = None):
    resolved_app = app_id or request.headers.get("x-argus-app-id", "default-demo")
    user_msgs = [str(m.get("content", "")) for m in req.messages if m.get("role") == "user"]
    prompt = user_msgs[-1] if user_msgs else (str(req.messages[-1].get("content", "")) if req.messages else "")
    try:
        res = ARGUS.proxy_request(
            app_id=resolved_app,
            prompt=prompt,
            session_id=req.session_id or req.user or "openai-sdk",
            user_id=req.user or "sdk-user",
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except Exception as e:
        raise HTTPException(502, f"Upstream proxy error: {str(e)}")

    return {
        "id": f"chatcmpl-argus-{res.get('event_id', '0')}",
        "object": "chat.completion",
        "model": req.model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": res.get("reply", "")},
                "finish_reason": "content_filter" if res.get("blocked") else "stop",
            }
        ],
        "argus": {
            "app_id": resolved_app,
            "action": res.get("action"),
            "blocked": res.get("blocked"),
            "redacted": res.get("redacted"),
            "risk_score": res.get("risk_score"),
            "signals": res.get("signals"),
            "latency_ms": res.get("latency_ms"),
        },
    }
