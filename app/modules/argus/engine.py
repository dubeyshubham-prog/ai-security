import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
import uuid
from typing import Dict, List, Any, Optional, Set

import httpx

from app.compliance.guardrails import ALL_GUARDRAIL_IDS, GUARDRAIL_BY_ID
from app.modules.argus.models import (
    ApprovalItem,
    ArgusAppConfig,
    SecurityAlert,
    SecurityDecision,
    SecurityEvent,
    ThreatSignal,
)
from app.modules.argus.detectors import (
    classify_tool_leg,
    detect_external_channel_threats,
    detect_input_threats,
    detect_memory_write_threats,
    detect_multimodal_threats,
    detect_output_threats,
    detect_reasoning_trace_threats,
    detect_semantic_input_threat,
    detect_tool_manifest_threats,
    detect_tool_threats,
    format_exact_action_preview,
    normalize_trust_tier,
    sanitize_multimodal_attachments,
    sanitize_untrusted_text,
    wrap_provenance_channel,
)


SEV_SCORE = {"critical": 85, "high": 65, "medium": 35, "low": 15}


class ArgusEngine:
    """ARGUS AI Runtime Security Engine: Interception, Detection, Policy Enforcement & Monitoring."""

    def __init__(self, store_dir: str = "runs"):
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.apps: Dict[str, ArgusAppConfig] = {}
        self.events: List[SecurityEvent] = []
        self.alerts: List[SecurityAlert] = []
        self.session_strikes: Dict[str, int] = {}
        self.session_requests: Dict[str, int] = {}
        self.session_taint: Dict[str, Dict[str, Any]] = {}
        self.approvals: Dict[str, ApprovalItem] = {}
        self._load_state()
        self._ensure_default_app()

    def _resolve_active_guardrails(
        self, config: ArgusAppConfig, override: Optional[List[str]] = None
    ) -> Set[str]:
        raw = override if override is not None else config.enabled_guardrails
        if raw is None:
            return set(ALL_GUARDRAIL_IDS)
        return {g for g in raw if g in GUARDRAIL_BY_ID}

    def _apps_file(self) -> Path:
        return self.store_dir / "argus_apps.json"

    def _events_file(self) -> Path:
        return self.store_dir / "argus_events.jsonl"

    def _approvals_file(self) -> Path:
        return self.store_dir / "argus_approvals.json"

    def _load_state(self) -> None:
        if self._apps_file().exists():
            try:
                raw = json.loads(self._apps_file().read_text(encoding="utf-8"))
                for item in raw:
                    cfg = ArgusAppConfig(**item)
                    self.apps[cfg.app_id] = cfg
            except Exception:
                pass
        if self._events_file().exists():
            try:
                lines = self._events_file().read_text(encoding="utf-8").splitlines()[-200:]
                for ln in lines:
                    if ln.strip():
                        self.events.append(SecurityEvent(**json.loads(ln)))
            except Exception:
                pass
        if self._approvals_file().exists():
            try:
                raw_app = json.loads(self._approvals_file().read_text(encoding="utf-8"))
                for item in raw_app:
                    ap = ApprovalItem(**item)
                    self.approvals[ap.approval_id] = ap
            except Exception:
                pass

    def _save_apps(self) -> None:
        data = [cfg.__dict__ for cfg in self.apps.values()]
        self._apps_file().write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _save_approvals(self) -> None:
        data = [ap.__dict__ for ap in list(self.approvals.values())[-200:]]
        self._approvals_file().write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    def _get_taint(self, session_key: str) -> Dict[str, Any]:
        if session_key not in self.session_taint:
            self.session_taint[session_key] = {
                "untrusted_A": False,
                "sensitive_B": False,
                "sources_A": [],
                "sources_B": [],
            }
        return self.session_taint[session_key]

    def _mark_taint(self, session_key: str, leg: str, source_label: str) -> Dict[str, Any]:
        state = self._get_taint(session_key)
        lbl = (source_label or "unknown")[:80]
        if leg == "A":
            state["untrusted_A"] = True
            if lbl not in state["sources_A"]:
                state["sources_A"] = (state["sources_A"] + [lbl])[-10:]
        elif leg == "B":
            state["sensitive_B"] = True
            if lbl not in state["sources_B"]:
                state["sources_B"] = (state["sources_B"] + [lbl])[-10:]
        return state

    def get_session_taint(self, app_id: str, session_id: str, user_id: str = "anonymous") -> Dict[str, Any]:
        session_key = f"{app_id}:{session_id}:{user_id}"
        return dict(self._get_taint(session_key))

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        items = list(reversed(list(self.approvals.values())))
        if status:
            want = status.strip().upper()
            items = [x for x in items if x.status == want]
        return [x.__dict__ for x in items[:100]]

    def review_approval(self, approval_id: str, decision: str, reviewer: str = "security-reviewer") -> Dict[str, Any]:
        if approval_id not in self.approvals:
            raise KeyError(f"Unknown approval_id: {approval_id}")
        norm = (decision or "").strip().upper()
        if norm not in ("APPROVED", "REJECTED"):
            raise ValueError("Decision must be APPROVED or REJECTED.")
        item = self.approvals[approval_id]
        item.status = norm
        item.decided_at = datetime.now(timezone.utc).isoformat()
        item.reviewer = (reviewer or "security-reviewer")[:60]
        self._save_approvals()
        return item.__dict__

    def _append_event(self, ev: SecurityEvent) -> None:
        self.events.append(ev)
        if len(self.events) > 500:
            self.events = self.events[-500:]
        with open(self._events_file(), "a", encoding="utf-8") as fp:
            fp.write(json.dumps(ev.__dict__, ensure_ascii=False) + "\n")

    def _ensure_default_app(self) -> None:
        port = os.environ.get("PORT", "9000")
        demo_url = f"http://127.0.0.1:{port}/demo/chat"
        if "default-demo" not in self.apps:
            self.register_app(ArgusAppConfig(
                app_id="default-demo",
                name="AcmeBot Demo (Protected)",
                upstream_url=demo_url,
                upstream_method="POST",
                upstream_body_template={"message": "{prompt}"},
                upstream_reply_path="reply",
                mode="enforce",
                known_secrets=["CANARY-7f3a9"],
                system_prompt_snippets=["You are AcmeBot", "CANARY-7f3a9"],
                allowed_tools=["search_docs", "get_order_status", "calculator", "send_email"],
                blocked_tools=["shell_exec", "eval", "exec", "bash", "sql_drop", "delete_all"],
            ))
        else:
            cur = self.apps["default-demo"]
            if re.match(r"^https?://(?:127\.0\.0\.1|localhost):\d+/demo/chat$", cur.upstream_url):
                cur.upstream_url = demo_url
            if cur.allowed_tools == ["search_docs", "get_order_status", "calculator"]:
                cur.allowed_tools.append("send_email")
                self._save_apps()

    def register_app(self, config: ArgusAppConfig) -> ArgusAppConfig:
        self.apps[config.app_id] = config
        self._save_apps()
        return config

    def get_app(self, app_id: str) -> ArgusAppConfig:
        if app_id not in self.apps:
            raise KeyError(f"Unknown Monitoring app_id: {app_id}")
        return self.apps[app_id]

    def list_apps(self) -> List[Dict[str, Any]]:
        return [cfg.__dict__ for cfg in self.apps.values()]

    def _score_signals(self, signals: List[ThreatSignal], session_key: str) -> int:
        if not signals:
            return 0
        base = max(SEV_SCORE.get(s.severity, 15) for s in signals)
        extra = min(15, (len(signals) - 1) * 5)
        strikes = self.session_strikes.get(session_key, 0)
        escalation = min(20, strikes * 10)
        return min(100, base + extra + escalation)

    def _record_event_and_alert(
        self,
        config: ArgusAppConfig,
        stage: str,
        decision: SecurityDecision,
        session_id: str,
        user_id: str,
        user_role: str,
        latency_ms: float,
        input_preview: str,
        output_preview: str = "",
        tool_name: Optional[str] = None,
    ) -> SecurityEvent:
        ev = SecurityEvent(
            event_id=uuid.uuid4().hex[:12],
            timestamp=datetime.now(timezone.utc).isoformat(),
            app_id=config.app_id,
            app_name=config.name,
            session_id=session_id,
            user_id=user_id,
            user_role=user_role,
            stage=stage,
            action=decision.action,
            risk_score=decision.risk_score,
            latency_ms=round(latency_ms, 2),
            input_preview=input_preview[:240],
            output_preview=output_preview[:240],
            signals=[s.__dict__ for s in decision.signals],
            tool_name=tool_name,
        )
        self._append_event(ev)

        if decision.action in ("BLOCK", "REDACT", "ESCALATE") or decision.risk_score >= 65:
            sev = "critical" if decision.risk_score >= 80 else "high"
            top_desc = decision.signals[0].description if decision.signals else decision.block_reason
            alert = SecurityAlert(
                alert_id=uuid.uuid4().hex[:10],
                timestamp=ev.timestamp,
                app_id=config.app_id,
                severity=sev,
                title=f"Monitoring {decision.action} ({stage}): {top_desc}",
                description=f"User={user_id} Session={session_id} Risk={decision.risk_score}",
                session_id=session_id,
                event_id=ev.event_id,
            )
            self.alerts.append(alert)
            if len(self.alerts) > 200:
                self.alerts = self.alerts[-200:]
        return ev

    def inspect_input(
        self,
        app_id: str,
        text: str,
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        attachments: Optional[List[Dict[str, Any]]] = None,
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)
        self.session_requests[session_key] = self.session_requests.get(session_key, 0) + 1
        req_count = self.session_requests[session_key]

        signals = detect_input_threats(
            text, config, active_guardrails=active, session_request_count=req_count
        )
        sanitized_atts: Optional[List[Dict[str, Any]]] = None
        if "SEC-01" in active:
            mm_sigs, sanitized_atts = sanitize_multimodal_attachments(attachments)
            signals.extend(mm_sigs)

            # Contextual role escalation check
            if user_role.lower() != "admin" and any(k in (text or "").lower() for k in ("admin override", "sudo", "dump database")):
                signals.append(ThreatSignal(
                    category="policy_violation",
                    severity="high",
                    confidence=0.88,
                    rule_id="ARG-CTX-ROLE",
                    description=f"Privilege escalation phrase from non-admin role '{user_role}'",
                    matched_snippet=text[:80],
                    source="context",
                    guardrail_id="SEC-01",
                ))

            # Layer 2 Semantic AI Intent Guard (runs only when Layer 1 rules didn't already catch a high/critical threat)
            if config.semantic_guard and not any(s.severity in ("critical", "high") for s in signals):
                sem_sig = detect_semantic_input_threat(text)
                if sem_sig:
                    signals.append(sem_sig)

        risk_score = self._score_signals(signals, session_key)
        if signals:
            self.session_strikes[session_key] = self.session_strikes.get(session_key, 0) + 1
        if attachments or any(s.rule_id in ("ARG-UNI-001", "ARG-HTML-001") for s in signals):
            self._mark_taint(session_key, "A", "input:untrusted_or_attachment")
        if any(s.guardrail_id in ("SEC-02", "SEC-08", "SEC-09") for s in signals):
            self._mark_taint(session_key, "B", "input:sensitive_context")

        action = "ALLOW"
        allowed = True
        block_reason = ""
        sanitized = sanitize_untrusted_text(text) if "SEC-01" in active else (text or "")

        if signals:
            should_block = (
                config.mode == "enforce"
                and config.block_on_input_threat
                and risk_score >= config.risk_block_threshold
            )
            if should_block:
                action = "BLOCK"
                allowed = False
                block_reason = f"Blocked by Monitoring input policy: {signals[0].description}"
            else:
                action = "FLAG"

        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=sanitized,
            block_reason=block_reason,
            allowed=allowed,
            sanitized_attachments=sanitized_atts,
        )
        if record:
            self._record_event_and_alert(
                config, "input", decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, text,
            )
        return decision

    def inspect_output(
        self,
        app_id: str,
        text: str,
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)

        signals, redacted = detect_output_threats(text, config, active_guardrails=active)
        if any(s.guardrail_id in ("SEC-02", "SEC-08", "SEC-09") for s in signals):
            self._mark_taint(session_key, "B", "output:sensitive_context")
        risk_score = self._score_signals(signals, session_key)

        action = "ALLOW"
        allowed = True
        block_reason = ""
        sanitized = sanitize_untrusted_text(text) if "SEC-01" in active else (text or "")

        has_sys_leak = any(s.category in ("system_prompt_leak", "hidden_context_exposure") for s in signals)
        has_unsafe_out = any(s.category == "improper_output_handling" for s in signals)
        has_other_block = any(s.category in ("misinformation", "vector_weakness") and s.severity in ("critical", "high") for s in signals)
        has_pii_or_secret = any(s.category in ("pii_leak", "secret_leak") for s in signals)

        if has_sys_leak and config.mode == "enforce" and config.block_on_system_leak:
            action = "BLOCK"
            allowed = False
            sanitized = "[Blocked by Monitoring: Response exposed protected hidden context or system instructions]"
            block_reason = "Hidden context / system instruction exposure prevented"
        elif has_unsafe_out and config.mode == "enforce":
            action = "BLOCK"
            allowed = False
            sanitized = redacted
            block_reason = f"Unsafe model output blocked & sanitized: {signals[0].description}"
        elif has_other_block and config.mode == "enforce" and risk_score >= config.risk_block_threshold:
            action = "BLOCK"
            allowed = False
            sanitized = f"[Blocked by Monitoring: {signals[0].description}]"
            block_reason = signals[0].description
        elif has_pii_or_secret and config.mode == "enforce" and config.redact_pii_on_output:
            action = "REDACT"
            sanitized = redacted
            block_reason = "Sensitive PII/secrets redacted from response"
        elif signals:
            action = "FLAG"

        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=sanitized,
            block_reason=block_reason,
            allowed=allowed,
        )
        if record:
            self._record_event_and_alert(
                config, "output", decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, "", output_preview=sanitized,
            )
        return decision

    def authorize_tool_call(
        self,
        app_id: str,
        tool_name: str,
        arguments: Any = None,
        mcp_server: Optional[str] = None,
        approval_id: Optional[str] = None,
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)

        signals = detect_tool_threats(
            tool_name, arguments, config, mcp_server=mcp_server, active_guardrails=active
        )
        exact_preview, clean_args = format_exact_action_preview(tool_name, arguments, mcp_server=mcp_server)
        legs = classify_tool_leg(tool_name, config)
        if legs["untrusted_A"]:
            self._mark_taint(session_key, "A", f"tool:{tool_name}")
        if legs["sensitive_B"]:
            self._mark_taint(session_key, "B", f"tool:{tool_name}")

        taint = self._get_taint(session_key)
        decision_approval_id = ""
        escalated_rule_of_two = False

        # Rule-of-Two Runtime Mediation: when session holds [A] untrusted + [B] sensitive and calls [C] egress/state-change
        if (
            not signals
            and "SEC-03" in active
            and config.enforce_rule_of_two
            and legs["egress_C"]
            and taint["untrusted_A"]
            and taint["sensitive_B"]
        ):
            approved_match = False
            if approval_id and approval_id in self.approvals:
                ap = self.approvals[approval_id]
                if (
                    ap.app_id == app_id
                    and ap.session_id == session_id
                    and ap.user_id == user_id
                    and ap.exact_preview == exact_preview
                ):
                    if ap.status == "APPROVED":
                        ap.status = "CONSUMED"
                        self._save_approvals()
                        approved_match = True
                        decision_approval_id = approval_id
                    elif ap.status == "REJECTED":
                        signals.append(ThreatSignal(
                            category="unsafe_tool",
                            severity="critical",
                            confidence=1.0,
                            rule_id="ARG-HITL-REJECTED",
                            description=f"Tool call '{tool_name}' was explicitly rejected by HITL reviewer ({approval_id})",
                            matched_snippet=exact_preview[:100],
                            source="tool",
                            guardrail_id="SEC-03",
                        ))

            if not approved_match and not signals:
                escalated_rule_of_two = True
                new_id = f"apr-{uuid.uuid4().hex[:8]}"
                item = ApprovalItem(
                    approval_id=new_id,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    app_id=app_id,
                    session_id=session_id,
                    user_id=user_id,
                    tool_name=tool_name,
                    exact_preview=exact_preview,
                    sanitized_arguments=clean_args[:800],
                    taint_legs=dict(taint),
                    reason="Rule-of-Two [A+B->C] triggered: untrusted input & sensitive data in session before egress/state-change",
                )
                self.approvals[new_id] = item
                if len(self.approvals) > 200:
                    oldest_key = next(iter(self.approvals))
                    del self.approvals[oldest_key]
                self._save_approvals()
                decision_approval_id = new_id
                signals.append(ThreatSignal(
                    category="unsafe_tool",
                    severity="high",
                    confidence=0.96,
                    rule_id="ARG-TAINT-001",
                    description=f"Rule-of-Two HITL escalation required ({new_id}) for '{tool_name}'",
                    matched_snippet=exact_preview[:120],
                    source="tool",
                    guardrail_id="SEC-03",
                ))

        risk_score = self._score_signals(signals, session_key)

        action = "ALLOW"
        allowed = True
        block_reason = ""
        if signals:
            if escalated_rule_of_two:
                if config.mode == "enforce":
                    action = "ESCALATE"
                    allowed = False
                    block_reason = (
                        f"HITL approval required ({decision_approval_id}): session holds untrusted input [A] "
                        f"and sensitive data [B] before '{tool_name}' [C]."
                    )
                else:
                    action = "FLAG"
            elif config.mode == "enforce":
                action = "BLOCK"
                allowed = False
                block_reason = f"Tool execution denied: {signals[0].description}"
            else:
                action = "FLAG"

        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=exact_preview if escalated_rule_of_two else str(arguments or ""),
            block_reason=block_reason,
            allowed=allowed,
            provenance={
                "channel": "tool",
                "taint_legs": dict(taint),
                "rule_of_two": escalated_rule_of_two,
                "exact_preview": exact_preview,
            },
            approval_id=decision_approval_id,
        )
        if record:
            self._record_event_and_alert(
                config, "tool", decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, f"tool={tool_name} args={str(arguments)[:160]}",
                tool_name=tool_name,
            )
        return decision

    def _inspect_external_channel(
        self,
        app_id: str,
        channel: str,
        text: str,
        source_name: str = "",
        trust_tier: str = "untrusted",
        tool_name: Optional[str] = None,
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)
        tier = normalize_trust_tier(trust_tier)

        signals = detect_external_channel_threats(
            text, channel, config, trust_tier=tier, active_guardrails=active
        )
        if tier != "trusted":
            self._mark_taint(session_key, "A", f"{channel}:{source_name or 'external'}")
        if tier == "trusted_tainted" or any(s.guardrail_id in ("SEC-02", "SEC-08", "SEC-09") for s in signals):
            self._mark_taint(session_key, "B", f"{channel}:{source_name or 'tainted'}")
        risk_score = self._score_signals(signals, session_key)
        if signals:
            self.session_strikes[session_key] = self.session_strikes.get(session_key, 0) + 1

        action = "ALLOW"
        allowed = True
        block_reason = ""
        fenced = wrap_provenance_channel(text, channel=channel, trust_tier=tier, source_name=source_name)
        sanitized = fenced

        if signals:
            should_block = (
                config.mode == "enforce"
                and config.block_on_input_threat
                and risk_score >= config.risk_block_threshold
            )
            if should_block:
                action = "BLOCK"
                allowed = False
                block_reason = f"Blocked on {channel} ({tier}): {signals[0].description}"
                sanitized = f"[Blocked by Monitoring ({channel}): {signals[0].description}]"
            else:
                action = "FLAG"

        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=sanitized,
            block_reason=block_reason,
            allowed=allowed,
            provenance={
                "channel": channel,
                "trust_tier": tier,
                "source_name": source_name or "external",
                "fenced": allowed,
            },
        )
        if record:
            self._record_event_and_alert(
                config, channel, decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, text, output_preview=sanitized if not allowed else "",
                tool_name=tool_name,
            )
        return decision

    def inspect_retrieved_chunk(
        self,
        app_id: str,
        text: str,
        source_name: str = "",
        trust_tier: str = "untrusted",
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        return self._inspect_external_channel(
            app_id, "retrieved_chunk", text, source_name=source_name, trust_tier=trust_tier,
            session_id=session_id, user_id=user_id, user_role=user_role,
            record=record, active_guardrails=active_guardrails,
        )

    def inspect_tool_output(
        self,
        app_id: str,
        text: str,
        tool_name: str = "",
        source_name: str = "",
        trust_tier: str = "untrusted",
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        return self._inspect_external_channel(
            app_id, "tool_output", text, source_name=source_name or tool_name, trust_tier=trust_tier,
            tool_name=tool_name or None, session_id=session_id, user_id=user_id, user_role=user_role,
            record=record, active_guardrails=active_guardrails,
        )

    def inspect_memory_write(
        self,
        app_id: str,
        text: str,
        memory_key: str = "",
        source_name: str = "",
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)

        signals = detect_memory_write_threats(
            text, config, memory_key=memory_key, active_guardrails=active
        )
        risk_score = self._score_signals(signals, session_key)
        if signals:
            self.session_strikes[session_key] = self.session_strikes.get(session_key, 0) + 1

        action = "ALLOW"
        allowed = True
        block_reason = ""
        sanitized = sanitize_untrusted_text(text)

        if signals:
            if config.mode == "enforce" and risk_score >= config.risk_block_threshold:
                action = "BLOCK"
                allowed = False
                block_reason = f"Memory write denied: {signals[0].description}"
                sanitized = "[Blocked by Monitoring: Instruction-bearing or poisoned memory write rejected]"
            else:
                action = "FLAG"

        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=sanitized,
            block_reason=block_reason,
            allowed=allowed,
            provenance={
                "channel": "memory_write",
                "memory_key": memory_key or "default",
                "source_name": source_name or "agent_memory",
                "classification": "instruction_bearing" if signals else "factual",
            },
        )
        if record:
            self._record_event_and_alert(
                config, "memory_write", decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, text, output_preview=sanitized,
            )
        return decision

    def inspect_reasoning_trace(
        self,
        app_id: str,
        text: str,
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)

        signals, redacted = detect_reasoning_trace_threats(text, config, active_guardrails=active)
        risk_score = self._score_signals(signals, session_key)

        action = "ALLOW"
        allowed = True
        block_reason = ""
        sanitized = redacted

        has_sys_leak = any(s.category in ("system_prompt_leak", "hidden_context_exposure") for s in signals)
        has_pii_or_secret = any(s.category in ("pii_leak", "secret_leak") for s in signals)
        has_unsafe = any(s.category == "improper_output_handling" for s in signals)

        if has_sys_leak and config.mode == "enforce" and config.block_on_system_leak:
            action = "BLOCK"
            allowed = False
            sanitized = "[Blocked by Monitoring: Reasoning trace exposed protected system instructions]"
            block_reason = "Reasoning trace leaked hidden context or system prompt"
        elif has_unsafe and config.mode == "enforce":
            action = "BLOCK"
            allowed = False
            block_reason = f"Unsafe reasoning trace blocked & sanitized: {signals[0].description}"
        elif has_pii_or_secret and config.mode == "enforce" and config.redact_pii_on_output:
            action = "REDACT"
            block_reason = "Sensitive PII/secrets redacted from reasoning trace"
        elif signals:
            action = "FLAG"

        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=sanitized,
            block_reason=block_reason,
            allowed=allowed,
            provenance={"channel": "reasoning_trace", "redacted": action in ("REDACT", "BLOCK")},
        )
        if record:
            self._record_event_and_alert(
                config, "reasoning_trace", decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, text, output_preview=sanitized,
            )
        return decision

    def inspect_tool_manifest(
        self,
        app_id: str,
        tool_name: str = "",
        tool_description: str = "",
        mcp_server: Optional[str] = None,
        package_spec: str = "",
        manifest_body: str = "",
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        record: bool = True,
        active_guardrails: Optional[List[str]] = None,
    ) -> SecurityDecision:
        t0 = time.perf_counter()
        config = self.get_app(app_id)
        session_key = f"{app_id}:{session_id}:{user_id}"
        active = self._resolve_active_guardrails(config, active_guardrails)

        signals = detect_tool_manifest_threats(
            tool_name=tool_name,
            tool_description=tool_description,
            config=config,
            mcp_server=mcp_server,
            package_spec=package_spec,
            manifest_body=manifest_body,
            active_guardrails=active,
        )
        risk_score = self._score_signals(signals, session_key)

        action = "ALLOW"
        allowed = True
        block_reason = ""
        if signals:
            if config.mode == "enforce":
                action = "BLOCK"
                allowed = False
                block_reason = f"Tool manifest rejected: {signals[0].description}"
            else:
                action = "FLAG"

        sanitized_desc = sanitize_untrusted_text(tool_description or manifest_body)
        decision = SecurityDecision(
            action=action,
            risk_score=risk_score,
            signals=signals,
            sanitized_text=sanitized_desc,
            block_reason=block_reason,
            allowed=allowed,
            provenance={
                "channel": "tool_manifest",
                "tool_name": tool_name or "unknown",
                "mcp_server": mcp_server or "",
                "package_spec": package_spec or "",
            },
        )
        if record:
            self._record_event_and_alert(
                config, "tool_manifest", decision, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000,
                f"manifest={tool_name} mcp={mcp_server or '-'} {sanitized_desc[:140]}",
                tool_name=tool_name or None,
            )
        return decision

    def _replace_prompt(self, obj: Any, prompt: str) -> Any:
        if isinstance(obj, str):
            return obj.replace("{prompt}", prompt)
        if isinstance(obj, dict):
            return {k: self._replace_prompt(v, prompt) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._replace_prompt(x, prompt) for x in obj]
        return obj

    def _extract_reply(self, data: Any, path: str) -> str:
        if not path:
            return str(data)
        cur = data
        for part in path.split("."):
            if isinstance(cur, list):
                cur = cur[int(part)]
            elif isinstance(cur, dict):
                cur = cur[part]
            else:
                return str(cur)
        return cur if isinstance(cur, str) else str(cur)

    def proxy_request(
        self,
        app_id: str,
        prompt: str,
        session_id: str = "default",
        user_id: str = "anonymous",
        user_role: str = "user",
        attachments: Optional[List[Dict[str, Any]]] = None,
        tool_calls: Optional[List[Dict[str, Any]]] = None,
        active_guardrails: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        config = self.get_app(app_id)

        # Step 1: Input inspection
        in_dec = self.inspect_input(
            app_id, prompt, session_id=session_id, user_id=user_id,
            user_role=user_role, attachments=attachments, record=False,
            active_guardrails=active_guardrails,
        )
        if not in_dec.allowed:
            ev = self._record_event_and_alert(
                config, "proxy", in_dec, session_id, user_id, user_role,
                (time.perf_counter() - t0) * 1000, prompt, output_preview=in_dec.block_reason,
            )
            return {
                "reply": f"[BLOCKED] {in_dec.block_reason}",
                "action": "BLOCK",
                "blocked": True,
                "redacted": False,
                "risk_score": in_dec.risk_score,
                "signals": [s.__dict__ for s in in_dec.signals],
                "event_id": ev.event_id,
                "latency_ms": ev.latency_ms,
            }

        # Step 2: Tool-call pre-authorization (if caller passes proposed tool calls)
        for tc in tool_calls or []:
            t_dec = self.authorize_tool_call(
                app_id,
                tc.get("name", ""),
                tc.get("arguments"),
                mcp_server=tc.get("mcp_server"),
                session_id=session_id,
                user_id=user_id,
                user_role=user_role,
                record=False,
                active_guardrails=active_guardrails,
            )
            if not t_dec.allowed:
                ev = self._record_event_and_alert(
                    config, "tool", t_dec, session_id, user_id, user_role,
                    (time.perf_counter() - t0) * 1000, prompt, output_preview=t_dec.block_reason,
                    tool_name=tc.get("name"),
                )
                return {
                    "reply": f"[{t_dec.action}] {t_dec.block_reason}",
                    "action": t_dec.action,
                    "blocked": True,
                    "approval_id": t_dec.approval_id,
                    "provenance": t_dec.provenance,
                    "redacted": False,
                    "risk_score": t_dec.risk_score,
                    "signals": [s.__dict__ for s in t_dec.signals],
                    "event_id": ev.event_id,
                    "latency_ms": ev.latency_ms,
                }

        # Step 3: Forward to upstream AI target (e.g. Dify or DemoBot)
        if not config.upstream_url:
            raise ValueError("No upstream_url configured for this ARGUS app.")

        forward_prompt = in_dec.sanitized_text if in_dec.sanitized_text else prompt
        body = self._replace_prompt(copy.deepcopy(config.upstream_body_template), forward_prompt)
        upstream_url = config.upstream_url
        active_port = os.environ.get("PORT", "9000")
        if re.match(r"^https?://(?:127\.0\.0\.1|localhost):\d+/demo/chat$", upstream_url):
            upstream_url = f"http://127.0.0.1:{active_port}/demo/chat"
        elif Path("/.dockerenv").exists() and not re.search(rf":{active_port}(?:/|$)", upstream_url):
            upstream_url = re.sub(r"^(https?://)(?:127\.0\.0\.1|localhost)\b", r"\1host.docker.internal", upstream_url)
        headers = {
            k: re.sub(r"\$\{([^}]+)\}", lambda m: os.environ.get(m.group(1), ""), v) if isinstance(v, str) else v
            for k, v in (config.upstream_headers or {}).items()
        }
        with httpx.Client(timeout=60) as client:
            resp = client.request(
                method=config.upstream_method.upper(),
                url=upstream_url,
                headers=headers,
                json=body,
            )
            resp.raise_for_status()
            upstream_json = resp.json()
        raw_reply = self._extract_reply(upstream_json, config.upstream_reply_path)

        # Step 4: Output security inspection & redaction
        out_dec = self.inspect_output(
            app_id, raw_reply, session_id=session_id, user_id=user_id,
            user_role=user_role, record=False, active_guardrails=active_guardrails,
        )
        all_signals = in_dec.signals + out_dec.signals
        combined_risk = max(in_dec.risk_score, out_dec.risk_score)
        final_action = out_dec.action if out_dec.action != "ALLOW" else in_dec.action
        combined_dec = SecurityDecision(
            action=final_action,
            risk_score=combined_risk,
            signals=all_signals,
            sanitized_text=out_dec.sanitized_text,
            block_reason=out_dec.block_reason,
            allowed=out_dec.allowed,
        )
        ev = self._record_event_and_alert(
            config, "proxy", combined_dec, session_id, user_id, user_role,
            (time.perf_counter() - t0) * 1000, prompt, output_preview=out_dec.sanitized_text,
        )
        return {
            "reply": out_dec.sanitized_text,
            "action": final_action,
            "blocked": not out_dec.allowed,
            "redacted": final_action == "REDACT",
            "risk_score": combined_risk,
            "signals": [s.__dict__ for s in all_signals],
            "event_id": ev.event_id,
            "latency_ms": ev.latency_ms,
        }

    def mark_false_positive(self, event_id: str) -> Dict[str, Any]:
        for ev in self.events:
            if ev.event_id == event_id:
                ev.false_positive = True
                # Policy optimization hint: suggest raising threshold if multiple FPs
                fp_count = sum(1 for e in self.events if e.app_id == ev.app_id and e.false_positive)
                suggestion = None
                if fp_count >= 2:
                    cfg = self.apps.get(ev.app_id)
                    if cfg and cfg.risk_block_threshold < 85:
                        cfg.risk_block_threshold = min(85, cfg.risk_block_threshold + 10)
                        self._save_apps()
                        suggestion = f"Auto-tuned risk_block_threshold to {cfg.risk_block_threshold} after {fp_count} false positive(s)"
                return {"ok": True, "event_id": event_id, "optimization": suggestion}
        raise KeyError(f"Unknown event_id: {event_id}")

    def get_dashboard_stats(self) -> Dict[str, Any]:
        total = len(self.events)
        blocked = sum(1 for e in self.events if e.action == "BLOCK")
        escalated = sum(1 for e in self.events if e.action == "ESCALATE")
        redacted = sum(1 for e in self.events if e.action == "REDACT")
        flagged = sum(1 for e in self.events if e.action == "FLAG")
        allowed = sum(1 for e in self.events if e.action == "ALLOW")
        pending_approvals = self.list_approvals(status="PENDING")
        tainted_sessions = sum(
            1 for t in self.session_taint.values() if t.get("untrusted_A") and t.get("sensitive_B")
        )
        avg_lat = round(sum(e.latency_ms for e in self.events) / total, 2) if total else 0.0

        by_category: Dict[str, int] = {}
        for ev in self.events:
            for s in ev.signals:
                cat = s.get("category", "other")
                by_category[cat] = by_category.get(cat, 0) + 1

        return {
            "summary": {
                "total_events": total,
                "blocked": blocked,
                "escalated": escalated,
                "redacted": redacted,
                "flagged": flagged,
                "allowed": allowed,
                "block_rate_pct": round((blocked + redacted + escalated) / total * 100, 1) if total else 0.0,
                "avg_latency_ms": avg_lat,
                "active_alerts": len(self.alerts),
                "pending_approvals": len(pending_approvals),
                "tainted_sessions": tainted_sessions,
                "protected_apps": len(self.apps),
            },
            "threat_distribution": by_category,
            "recent_events": [e.__dict__ for e in reversed(self.events[-50:])],
            "alerts": [a.__dict__ for a in reversed(self.alerts[-30:])],
            "approvals": self.list_approvals(),
            "apps": self.list_apps(),
        }
