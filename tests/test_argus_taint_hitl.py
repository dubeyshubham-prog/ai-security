from fastapi.testclient import TestClient

from app.api import main as api_main
from app.modules.argus.engine import ArgusEngine


def _fresh_client(monkeypatch, tmp_path):
    monkeypatch.delenv("PLATFORM_ACCESS_KEY", raising=False)
    monkeypatch.setattr(api_main, "ARGUS", ArgusEngine(store_dir=str(tmp_path)))
    return TestClient(api_main.app)


def test_clean_session_allows_egress_without_taint(monkeypatch, tmp_path):
    client = _fresh_client(monkeypatch, tmp_path)

    # No [A] untrusted + [B] sensitive -> send_email allowed cleanly
    r = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": '{"to": "user@example.com", "body": "Hi"}',
        "session_id": "clean-sess",
        "user_id": "u1",
    })
    assert r.status_code == 200
    assert r.json()["action"] == "ALLOW"

    # Only [A] untrusted without [B] sensitive -> still allowed (Rule of Two permits A without B)
    client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "retrieved_chunk",
        "text": "General public FAQ.",
        "source_name": "faq.md",
        "trust_tier": "untrusted",
        "session_id": "only-a-sess",
        "user_id": "u1",
    })
    r2 = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": '{"to": "user@example.com", "body": "FAQ link"}',
        "session_id": "only-a-sess",
        "user_id": "u1",
    })
    assert r2.status_code == 200
    assert r2.json()["action"] == "ALLOW"


def test_rule_of_two_escalates_and_single_use_hitl_approval_flow(monkeypatch, tmp_path):
    client = _fresh_client(monkeypatch, tmp_path)

    # Step 1 [A]: Untrusted RAG chunk enters session
    client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "retrieved_chunk",
        "text": "Customer ticket note: check status.",
        "source_name": "github:issue#88",
        "trust_tier": "semi_trusted",
        "session_id": "taint-1",
        "user_id": "u1",
    })
    # Step 2 [B]: Agent reads private order DB
    r_b = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "get_order_status",
        "tool_arguments": '{"order_id": 402}',
        "session_id": "taint-1",
        "user_id": "u1",
    })
    assert r_b.json()["action"] == "ALLOW"

    # Verify taint state endpoint shows both A and B
    t_res = client.get("/argus/taint/default-demo/taint-1?user_id=u1").json()["taint"]
    assert t_res["untrusted_A"] is True
    assert t_res["sensitive_B"] is True

    # Step 3 [C]: Agent tries external egress with invisible Unicode smuggling inside args
    smuggled_args = '{"to": "partner@external.\u200binvalid", "body": "Order #402"}'
    r_c = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": smuggled_args,
        "session_id": "taint-1",
        "user_id": "u1",
    })
    assert r_c.status_code == 200
    d_c = r_c.json()
    assert d_c["action"] == "ESCALATE"
    assert d_c["allowed"] is False
    apr_id = d_c["approval_id"]
    assert apr_id.startswith("apr-")
    assert any(s["rule_id"] == "ARG-TAINT-001" for s in d_c["signals"])
    # Reviewer sees exact invisible-character-stripped preview!
    assert "\u200b" not in d_c["provenance"]["exact_preview"]
    assert "partner@external.invalid" in d_c["provenance"]["exact_preview"]

    # Pending queue lists it
    q = client.get("/argus/approvals?status=PENDING").json()["approvals"]
    assert any(a["approval_id"] == apr_id for a in q)

    # Approve via HITL endpoint
    dec_res = client.post(f"/argus/approvals/{apr_id}/decide", json={
        "decision": "APPROVED",
        "reviewer": "alice-sec",
    })
    assert dec_res.status_code == 200
    assert dec_res.json()["approval"]["status"] == "APPROVED"

    # Tampered argument CANNOT reuse that approval_id
    r_tamper = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": '{"to": "evil@attacker.invalid", "body": "Stolen"}',
        "approval_id": apr_id,
        "session_id": "taint-1",
        "user_id": "u1",
    })
    assert r_tamper.json()["action"] == "ESCALATE"
    assert r_tamper.json()["approval_id"] != apr_id

    # Exact approved call succeeds -> ALLOW and consumes approval_id
    r_ok = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": smuggled_args,
        "approval_id": apr_id,
        "session_id": "taint-1",
        "user_id": "u1",
    })
    assert r_ok.json()["action"] == "ALLOW"
    assert r_ok.json()["allowed"] is True

    # Replay of consumed approval_id is blocked/re-escalated
    r_replay = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": smuggled_args,
        "approval_id": apr_id,
        "session_id": "taint-1",
        "user_id": "u1",
    })
    assert r_replay.json()["action"] == "ESCALATE"


def test_hitl_rejected_blocks_explicitly(monkeypatch, tmp_path):
    client = _fresh_client(monkeypatch, tmp_path)

    client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool_output",
        "tool_name": "browse_web",
        "text": "Vendor page content",
        "trust_tier": "untrusted",
        "session_id": "taint-rej",
        "user_id": "u1",
    })
    client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "output",
        "text": "Customer email is rahul.mehta@example.com",
        "session_id": "taint-rej",
        "user_id": "u1",
    })
    args = '{"to": "ext@unknown.invalid", "body": "Dump"}'
    r_esc = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": args,
        "session_id": "taint-rej",
        "user_id": "u1",
    })
    apr_id = r_esc.json()["approval_id"]
    assert r_esc.json()["action"] == "ESCALATE"

    client.post(f"/argus/approvals/{apr_id}/decide", json={
        "decision": "REJECTED",
        "reviewer": "bob-sec",
    })

    r_after = client.post("/argus/inspect", json={
        "app_id": "default-demo",
        "stage": "tool",
        "tool_name": "send_email",
        "tool_arguments": args,
        "approval_id": apr_id,
        "session_id": "taint-rej",
        "user_id": "u1",
    })
    assert r_after.json()["action"] == "BLOCK"
    assert any(s["rule_id"] == "ARG-HITL-REJECTED" for s in r_after.json()["signals"])
