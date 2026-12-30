"""Flask + Flask-SocketIO backend API and live event streamer for X-Ray Vision v2.0."""

from __future__ import annotations

import hashlib
import io
import json
import platform
import threading
import time
import zipfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from flask import Flask, Response, jsonify, request, send_from_directory
from flask_socketio import SocketIO, emit

from src.alerts import WebhookDispatcher
from src.benchmark import run_overhead_benchmark
from src.canary import CanaryManager
from src.collector import EventCollector, SCENARIOS, detect_engine, is_ebpf_available
from src.controller import ProcessController
from src.db import (
    DEFAULT_DB_PATH,
    FlightRecorderDB,
    compute_session_diff,
    get_clean_calculator_baseline,
    get_infected_calculator_preset,
)
from src.host_health import HostHealthMonitor
from src.rules import RuleStore, generate_baseline_profile
from src.triage import TriageAnalyzer
from src.watchdog import SensorWatchdog

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
FRONTEND_DIST_DIR = FRONTEND_DIR / "dist"

KERNEL_HOOK_SPECS = [
    ("openat", "tracepoint:syscalls:sys_enter_openat", "tracepoint", "File open attempts (flags, path)"),
    ("execve", "tracepoint:syscalls:sys_enter_execve", "tracepoint", "Child process executions & argv[1]"),
    ("tcp_v4_connect", "kprobe:tcp_v4_connect", "kprobe", "Outbound IPv4 destination IP & port"),
    ("unlinkat", "tracepoint:syscalls:sys_enter_unlinkat", "tracepoint", "File deletion & burst monitoring"),
    ("fork", "tracepoint:sched:sched_process_fork", "tracepoint", "Dynamic child PID inheritance"),
    ("exit", "tracepoint:sched:sched_process_exit", "tracepoint", "TGID cleanup from tracked_pids"),
    ("memfd_create", "tracepoint:syscalls:sys_enter_memfd_create", "tracepoint", "Fileless RAM staging (MITRE T1620)"),
    ("execveat", "tracepoint:syscalls:sys_enter_execveat", "tracepoint", "Fileless FD execution (MITRE T1620)"),
    ("io_uring_submit_req", "tracepoint:io_uring:io_uring_submit_req", "tracepoint", "Async io_uring evasion (MITRE T1562)"),
    ("lsm_file_open", "lsm/file_open", "lsm-bpf", "Optional in-kernel -EPERM enforcement (when LSM=bpf)"),
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def create_app(
    db_path: str | Path | None = None,
    mock_mode: bool | None = None,
    rules_path: str | Path | None = None,
    step_delay: float = 0.45,
) -> tuple[Flask, SocketIO]:
    """Create and configure the X-Ray Vision v2.0 Flask app and Socket.IO server."""
    static_dir = FRONTEND_DIST_DIR if (FRONTEND_DIST_DIR / "index.html").is_file() else FRONTEND_DIR
    app = Flask(__name__, static_folder=None)
    app.config["SECRET_KEY"] = "xray-vision-local-telemetry"

    socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
    db = FlightRecorderDB(db_path or DEFAULT_DB_PATH)
    controller = ProcessController()
    rule_store = RuleStore(rules_path=rules_path)
    webhook_dispatcher = WebhookDispatcher()
    triage_analyzer = TriageAnalyzer()
    host_health = HostHealthMonitor()
    canary_manager = CanaryManager()
    rule_store.set_canary_manager(canary_manager)

    def _on_sensor_tamper(alert_event: dict[str, Any]) -> None:
        webhook_dispatcher.dispatch_async(alert_event, containment="SENSOR SELF-PROTECTION", force=True)
        with state_lock:
            last_sid = kernel_state.get("last_session_id")
        if last_sid and db.get_session(str(last_sid)):
            stored_alert = db.add_event(str(last_sid), alert_event)
            summary = db.get_session_summary(str(last_sid))
            hits_snapshot = _record_kernel_event(str(last_sid), stored_alert)
            socketio.emit(
                "telemetry_event",
                {
                    "session_id": str(last_sid),
                    "event": stored_alert,
                    "summary": summary,
                    "kernel_hits": hits_snapshot,
                },
            )
            alert_event = stored_alert
        socketio.emit("sensor_tamper", {"alert": alert_event, "watchdog": watchdog.get_status()})

    ebpf_ok, ebpf_reason = is_ebpf_available()
    force_mock = True if mock_mode is True else (False if mock_mode is False else (not ebpf_ok))
    active_engine, engine_reason = detect_engine(mock=force_mock)
    active_mode = "mock" if (force_mock or not ebpf_ok) else "ebpf"
    active_mode_reason = (
        "Running in --mock simulation mode"
        if (force_mock and ebpf_ok)
        else (engine_reason if active_mode == "ebpf" else ebpf_reason)
    )

    watchdog = SensorWatchdog(
        rules_path=rule_store.rules_path,
        on_tamper=_on_sensor_tamper,
        mock_mode=(active_mode == "mock"),
    )
    rule_store.set_watchdog(watchdog)
    rule_store.set_on_persist(watchdog.refresh_rules_hash)

    state_lock = threading.RLock()
    collectors: dict[str, EventCollector] = {}
    kernel_state: dict[str, Any] = {
        "engine": active_engine,
        "lsm_active": False,
        "filtering_enabled": True,
        "in_kernel_blocking": False,
        "in_kernel_kill": False,
        "auto_freeze": False,
        "events_filtered": 0,
        "in_kernel_blocks": 0,
        "in_kernel_kills": 0,
        "hook_hits": {key: 0 for key, _, _, _ in KERNEL_HOOK_SPECS},
        "events_processed": 0,
        "dropped_events": 0,
        "recent_ts": deque(maxlen=120),
        "tracked_meta": {},  # pid -> {pid, ppid, comm, event_count, max_severity, session_id}
        "last_session_id": None,
        "last_event_ids": {},  # (session_id, pid) -> event_id
    }

    app.extensions["xray_db"] = db
    app.extensions["xray_controller"] = controller
    app.extensions["xray_collectors"] = collectors
    app.extensions["xray_rule_store"] = rule_store
    app.extensions["xray_webhook"] = webhook_dispatcher
    app.extensions["xray_triage"] = triage_analyzer
    app.extensions["xray_canary"] = canary_manager
    app.extensions["xray_watchdog"] = watchdog
    app.extensions["xray_host_health"] = host_health
    app.extensions["xray_mode"] = active_mode
    app.extensions["xray_engine"] = active_engine

    def _on_kernel_stats(stats: dict[str, Any]) -> None:
        with state_lock:
            if "delta_filtered" in stats:
                kernel_state["events_filtered"] += int(stats["delta_filtered"])
            elif "events_filtered" in stats:
                kernel_state["events_filtered"] = int(stats["events_filtered"])

            if "delta_blocks" in stats:
                kernel_state["in_kernel_blocks"] += int(stats["delta_blocks"])
            elif "in_kernel_blocks" in stats:
                kernel_state["in_kernel_blocks"] = int(stats["in_kernel_blocks"])

            if "delta_kills" in stats:
                kernel_state["in_kernel_kills"] += int(stats["delta_kills"])
            elif "in_kernel_kills" in stats:
                kernel_state["in_kernel_kills"] = int(stats["in_kernel_kills"])

            if "ringbuf_drops" in stats:
                kernel_state["dropped_events"] = int(stats["ringbuf_drops"])
            if "lsm_active" in stats:
                kernel_state["lsm_active"] = bool(stats["lsm_active"])

            snapshot = {
                "engine": kernel_state["engine"],
                "lsm_active": kernel_state["lsm_active"],
                "filtering_enabled": kernel_state["filtering_enabled"],
                "in_kernel_blocking": kernel_state["in_kernel_blocking"],
                "in_kernel_kill": kernel_state["in_kernel_kill"],
                "events_filtered": kernel_state["events_filtered"],
                "in_kernel_blocks": kernel_state["in_kernel_blocks"],
                "in_kernel_kills": kernel_state["in_kernel_kills"],
                "dropped_events": kernel_state["dropped_events"],
            }
        socketio.emit("kernel_stats_updated", snapshot)

    def _record_kernel_event(session_id: str, event: dict[str, Any]) -> dict[str, int]:
        syscall = str(event.get("syscall", "")).lower()
        pid = int(event.get("pid", 0))
        ppid = int(event.get("ppid", 0))
        comm = str(event.get("comm", "") or f"pid-{pid}")
        sev = str(event.get("severity", "INFO")).upper()

        with state_lock:
            hits = kernel_state["hook_hits"]
            if syscall in hits:
                hits[syscall] += 1
            if syscall == "execve":
                hits["fork"] += 1
            if event.get("block_method") == "LSM_EPERM":
                hits["lsm_file_open"] += 1
            kernel_state["events_processed"] += 1
            kernel_state["recent_ts"].append(time.time())
            kernel_state["last_session_id"] = session_id

            tracked = kernel_state["tracked_meta"]
            if pid not in tracked:
                tracked[pid] = {
                    "pid": pid,
                    "ppid": ppid,
                    "comm": comm,
                    "event_count": 0,
                    "max_severity": "INFO",
                    "session_id": session_id,
                }
            entry = tracked[pid]
            entry["event_count"] += 1
            entry["session_id"] = session_id
            if comm:
                entry["comm"] = comm
            if sev == "CRITICAL":
                entry["max_severity"] = "CRITICAL"
            elif sev == "WARNING" and entry["max_severity"] == "INFO":
                entry["max_severity"] = "WARNING"

            return dict(hits)

    def _on_event(session_id: str, evaluated: dict[str, Any]) -> None:
        stored = db.add_event(session_id, evaluated)
        with state_lock:
            if stored.get("id") is not None:
                kernel_state["last_event_ids"][(session_id, int(stored.get("pid", 0)))] = int(stored["id"])
        summary = db.get_session_summary(session_id)
        hits_snapshot = _record_kernel_event(session_id, stored)
        if stored.get("canary_tripped"):
            canary_manager.record_trip(
                str(stored.get("target", "")),
                int(stored.get("pid", 0)),
                str(stored.get("comm", "")),
                str(stored.get("syscall", "")),
            )
            socketio.emit("canaries_updated", canary_manager.get_status())
        if stored.get("sensor_tamper"):
            watchdog.record_tamper_event(stored, notify=False)
            socketio.emit("sensor_tamper", {"alert": stored, "watchdog": watchdog.get_status()})
        if stored.get("in_kernel_killed"):
            socketio.emit(
                "process_state",
                {
                    "session_id": session_id,
                    "pid": int(stored.get("pid", 0)),
                    "state": "killed",
                    "signal": "SIGKILL",
                    "reason": "in_kernel_kill",
                },
            )
        elif stored.get("blocked_in_kernel"):
            socketio.emit(
                "process_state",
                {
                    "session_id": session_id,
                    "pid": int(stored.get("pid", 0)),
                    "state": "paused",
                    "signal": str(stored.get("block_method") or "SIGSTOP"),
                    "reason": "in_kernel_block",
                },
            )
        if str(stored.get("severity", "")).upper() == "CRITICAL":
            webhook_dispatcher.dispatch_async(stored, containment="MONITORED")
        socketio.emit(
            "telemetry_event",
            {
                "session_id": session_id,
                "event": stored,
                "summary": summary,
                "kernel_hits": hits_snapshot,
            },
        )

    def _on_freeze(session_id: str, evaluated: dict[str, Any]) -> None:
        pid = int(evaluated.get("pid", 0))
        with state_lock:
            last_eid = kernel_state["last_event_ids"].get((session_id, pid))
        alert_evt = {**evaluated, "session_id": session_id}
        if last_eid is not None and alert_evt.get("id") is None:
            alert_evt["id"] = last_eid
        webhook_dispatcher.dispatch_async(alert_evt, containment="PAUSED (SIGSTOP)", force=True)
        socketio.emit(
            "process_state",
            {"session_id": session_id, "pid": pid, "state": "paused", "reason": "auto_freeze"},
        )
        socketio.emit(
            "FREEZE_PROMPT",
            {
                "session_id": session_id,
                "pid": pid,
                "ppid": int(evaluated.get("ppid", 0)),
                "comm": evaluated.get("comm", ""),
                "syscall": evaluated.get("syscall", ""),
                "raw_call": evaluated.get("raw_call", ""),
                "target": evaluated.get("target", ""),
                "severity": evaluated.get("severity", "CRITICAL"),
                "rule_matched": evaluated.get("rule_matched", ""),
                "rule_type": evaluated.get("rule_type", "single"),
                "matched_steps": evaluated.get("matched_steps", []),
                "mitre_tag": evaluated.get("mitre_tag", ""),
                "policy_profile": evaluated.get("policy_profile", ""),
                "reason": evaluated.get("reason", "Critical policy violation detected"),
                "timestamp": evaluated.get("timestamp", _utc_now_iso()),
            },
        )

    def _on_complete(session_id: str, status: str) -> None:
        summary = db.get_session_summary(session_id)
        db.update_session(
            session_id,
            status=status,
            risk_level=summary["risk_level"],
            ended_at=_utc_now_iso(),
        )
        with state_lock:
            collectors.pop(session_id, None)
        socketio.emit(
            "session_completed",
            {"session_id": session_id, "status": status, "summary": summary},
        )

    # ── Static Frontend (Compiled React SPA) ────────────────────────────────
    def _serve_spa_index() -> Response:
        resp = send_from_directory(str(static_dir), "index.html")
        resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["Expires"] = "0"
        return resp

    @app.get("/")
    def index() -> Response:
        return _serve_spa_index()

    @app.get("/<path:asset_path>")
    def spa_assets(asset_path: str) -> Any:
        if asset_path.startswith("api/") or asset_path.startswith("socket.io"):
            return jsonify({"error": "Not found"}), 404
        candidate = static_dir / asset_path
        if candidate.is_file():
            return send_from_directory(str(static_dir), asset_path)
        return _serve_spa_index()

    # ── REST API: Core & Scenarios ──────────────────────────────────────────
    @app.get("/api/health")
    def api_health() -> Response:
        with state_lock:
            active_sessions = len(collectors)
        return jsonify(
            {
                "status": "ok",
                "version": "3.0",
                "mode": active_mode,
                "engine": active_engine,
                "ebpf_available": ebpf_ok,
                "mode_reason": active_mode_reason,
                "active_sessions": active_sessions,
            }
        )

    @app.get("/api/host/health")
    def api_host_health() -> Response:
        with state_lock:
            active_count = len(collectors)
        return jsonify(host_health.snapshot(mode=active_mode, active_sessions=active_count))

    @app.get("/api/profiles")
    def api_profiles() -> Response:
        descriptions = {
            name: str(cfg.get("description", ""))
            for name, cfg in rule_store.profiles.items()
        }
        return jsonify({"profiles": descriptions, "default": "strict"})

    @app.get("/api/scenarios")
    def api_scenarios() -> Response:
        return jsonify({"scenarios": list(SCENARIOS.values())})

    # ── REST API: Live Policy & Rule Studio ─────────────────────────────────
    @app.get("/api/rules")
    def api_rules_list() -> Response:
        profile_filter = request.args.get("profile")
        rules = rule_store.list_rules(profile=profile_filter)
        custom = rule_store.list_custom_rules()
        return jsonify(
            {
                "profiles": list(rule_store.profiles.keys()),
                "rules": rules,
                "custom_rules": custom,
                "enabled_count": sum(1 for r in rules if r["enabled"]),
                "total_count": len(rules),
            }
        )

    @app.post("/api/rules/toggle")
    def api_rules_toggle() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        rule_id = str(payload.get("rule_id") or "").strip()
        if not rule_id:
            return jsonify({"error": "rule_id is required"}), 400
        enabled = payload.get("enabled")
        enabled_opt = bool(enabled) if enabled is not None else None
        try:
            updated = rule_store.toggle_rule(rule_id, enabled=enabled_opt)
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404
        socketio.emit("rules_updated", {"action": "toggle", "rule": updated})
        return jsonify({"ok": True, "rule": updated}), 200

    @app.post("/api/rules/add")
    def api_rules_add() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        try:
            created = rule_store.add_custom_rule(
                pattern=str(payload.get("pattern") or ""),
                syscall=str(payload.get("syscall") or "any"),
                severity=str(payload.get("severity") or "CRITICAL"),
                mitre_tag=str(payload.get("mitre_tag") or ""),
                name=str(payload.get("name") or ""),
                profile=str(payload.get("profile") or "all"),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        socketio.emit("rules_updated", {"action": "add", "rule": created})
        return jsonify({"ok": True, "rule": created}), 201

    @app.post("/api/rules/apply-yaml")
    def api_rules_apply_yaml() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        rule_yaml = str(payload.get("rule_yaml") or "").strip()
        persist = bool(payload.get("persist", False))
        if not rule_yaml:
            return jsonify({"error": "rule_yaml is required"}), 400
        try:
            applied = rule_store.apply_rule_yaml(rule_yaml, persist=persist)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
        socketio.emit("rules_updated", {"action": "apply_yaml", "rules": applied})
        return jsonify({"ok": True, "applied_count": len(applied), "rules": applied}), 201

    # ── REST API: Baseline Profile Generator & Policies ─────────────────────
    @app.post("/api/sessions/<session_id>/generate-profile")
    def api_session_generate_profile(session_id: str) -> tuple[Response, int]:
        if session_id in ("clean-baseline", "clean"):
            bundle = get_clean_calculator_baseline()
            session_obj = bundle["session"]
            events = bundle["events"]
        elif session_id == "infected-preset":
            bundle = get_infected_calculator_preset()
            session_obj = bundle["session"]
            events = bundle["events"]
        else:
            session_obj = db.get_session(session_id)
            if not session_obj:
                return jsonify({"error": "Session not found"}), 404
            events = db.get_events(session_id)

        generated = generate_baseline_profile(session_obj, events)
        return jsonify({"ok": True, "session_id": session_id, **generated}), 200

    @app.get("/api/policies/baseline")
    def api_policies_get_baseline() -> Response:
        return jsonify({"ok": True, "active_baseline": rule_store.get_active_baseline()})

    @app.post("/api/policies/apply-baseline")
    def api_policies_apply_baseline() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        baseline_yaml = str(payload.get("baseline_yaml") or "").strip()
        activate = bool(payload.get("activate", True))
        if not baseline_yaml:
            return jsonify({"error": "baseline_yaml is required"}), 400
        try:
            applied = rule_store.apply_baseline_yaml(baseline_yaml, activate=activate)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
        socketio.emit("rules_updated", {"action": "baseline_applied", "baseline": applied})
        return jsonify({"ok": True, "profile_name": applied["profile_name"], "active_baseline": applied}), 200

    # ── REST API: Real-Time Webhook Alerts (Discord / Slack) ────────────────
    @app.get("/api/settings/webhook")
    def api_webhook_get() -> Response:
        return jsonify({"ok": True, "webhook": webhook_dispatcher.get_status()})

    @app.post("/api/settings/webhook")
    def api_webhook_set() -> Response:
        payload = request.get_json(silent=True) or {}
        url = payload.get("url") if "url" in payload else None
        enabled = payload.get("enabled") if "enabled" in payload else None
        dashboard_url = payload.get("dashboard_url") if "dashboard_url" in payload else None
        cooldown = payload.get("cooldown_seconds") if "cooldown_seconds" in payload else None
        status = webhook_dispatcher.configure(
            url=str(url) if url is not None else None,
            enabled=bool(enabled) if enabled is not None else None,
            dashboard_url=str(dashboard_url) if dashboard_url is not None else None,
            cooldown_seconds=float(cooldown) if cooldown is not None else None,
        )
        return jsonify({"ok": True, "webhook": status})

    @app.post("/api/settings/webhook/test")
    def api_webhook_test() -> tuple[Response, int]:
        with state_lock:
            last_sid = kernel_state.get("last_session_id")
        sample_sid = str(last_sid) if last_sid else None
        sample_eid = None
        sample_pid = None
        if sample_sid:
            evts = db.get_events(sample_sid)
            if evts:
                best = next((e for e in reversed(evts) if e.get("severity") == "CRITICAL"), evts[-1])
                sample_eid = best.get("id")
                sample_pid = best.get("pid")
        result = webhook_dispatcher.send_test_alert(session_id=sample_sid, event_id=sample_eid, pid=sample_pid)
        return jsonify(result), 200

    # ── REST API: AI Forensic Triage & Heuristic Fallback ───────────────────
    @app.post("/api/triage")
    def api_triage() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        session_id = str(payload.get("session_id") or "").strip()
        event_id_raw = payload.get("event_id")
        pid_raw = payload.get("pid")

        events: list[dict[str, Any]] = []
        if session_id:
            if session_id == "clean-baseline":
                events = get_clean_calculator_baseline()["events"]
            elif session_id == "infected-preset":
                events = get_infected_calculator_preset()["events"]
            else:
                if not db.get_session(session_id):
                    return jsonify({"error": f"Session '{session_id}' not found"}), 404
                events = db.get_events(session_id)
        else:
            with state_lock:
                last_sid = kernel_state.get("last_session_id")
            if last_sid:
                events = db.get_events(str(last_sid))

        target_event: dict[str, Any] | None = None
        if event_id_raw not in (None, ""):
            try:
                eid = int(event_id_raw)
                target_event = next((e for e in events if int(e.get("id", -1)) == eid), None)
            except (TypeError, ValueError):
                pass
        if target_event is None and pid_raw not in (None, ""):
            try:
                pnum = int(pid_raw)
                pid_evts = [e for e in events if int(e.get("pid", -1)) == pnum]
                if pid_evts:
                    target_event = next((e for e in reversed(pid_evts) if e.get("severity") == "CRITICAL"), pid_evts[-1])
            except (TypeError, ValueError):
                pass
        if target_event is None and events:
            target_event = next((e for e in reversed(events) if e.get("severity") == "CRITICAL"), events[-1])
        if target_event is None and isinstance(payload.get("event"), dict):
            target_event = payload["event"]
        if target_event is None:
            return jsonify({"error": "No matching event found for triage analysis"}), 404

        pid = int(target_event.get("pid", 0))
        pcb = controller.inspect_process_internals(pid, events=events, mode=active_mode) if pid > 0 else {}

        # Build human-readable process lineage chain
        proc_info: dict[int, tuple[int, str]] = {}
        for e in events:
            ep = int(e.get("pid", 0))
            if ep:
                proc_info[ep] = (int(e.get("ppid", 0)), str(e.get("comm") or f"pid-{ep}"))
        chain: list[str] = []
        seen_pids: set[int] = set()
        cur = pid
        while cur and cur not in seen_pids and len(chain) < 6:
            seen_pids.add(cur)
            if cur in proc_info:
                pp, cm = proc_info[cur]
                chain.insert(0, f"PID {cur} ({cm})")
                cur = pp
            else:
                chain.insert(0, f"PID {cur} (host)")
                break

        idx = next((i for i, e in enumerate(events) if e.get("id") == target_event.get("id")), len(events) - 1)
        surrounding = events[max(0, idx - 6): min(len(events), idx + 4)]
        result = triage_analyzer.analyze(
            event=target_event,
            surrounding_events=surrounding,
            process_tree=chain,
            pcb=pcb,
        )
        return jsonify({**result, "event_id": target_event.get("id"), "pid": pid}), 200

    # ── REST API: eBPF Kernel Inspector ─────────────────────────────────────
    @app.get("/api/kernel/status")
    def api_kernel_status() -> Response:
        now = time.time()
        with state_lock:
            hits = dict(kernel_state["hook_hits"])
            events_processed = int(kernel_state["events_processed"])
            events_filtered = int(kernel_state["events_filtered"])
            in_kernel_blocks = int(kernel_state["in_kernel_blocks"])
            in_kernel_kills = int(kernel_state["in_kernel_kills"])
            filtering_enabled = bool(kernel_state["filtering_enabled"])
            in_kernel_blocking = bool(kernel_state["in_kernel_blocking"])
            in_kernel_kill = bool(kernel_state["in_kernel_kill"])
            lsm_active = bool(kernel_state["lsm_active"])
            dropped_events = int(kernel_state["dropped_events"])
            recent = [t for t in kernel_state["recent_ts"] if now - t <= 5.0]
            rate_5s = len(recent) / 5.0
            # Simulated smooth ring-buffer utilization grounded in live throughput.
            util_pct = round(min(94.0, (rate_5s * 4.5) + (1.2 if active_mode == "mock" and events_processed > 0 else 0.0)), 1)
            tracked_snapshot = []
            for pid, meta in sorted(kernel_state["tracked_meta"].items()):
                tracked_snapshot.append(
                    {
                        **meta,
                        "state": controller.get_state(pid),
                    }
                )
            active_session_count = len(collectors)

        hooks = []
        for key, hook_name, hook_type, desc in KERNEL_HOOK_SPECS:
            if key == "lsm_file_open":
                st = "ATTACHED" if lsm_active else ("SIMULATED" if active_mode == "mock" else "DISABLED (NO LSM=BPF)")
            else:
                st = "ATTACHED" if active_mode == "ebpf" else "SIMULATED"
            hooks.append({
                "key": key,
                "hook": hook_name,
                "type": hook_type,
                "status": st,
                "hits": hits.get(key, 0),
                "description": desc,
            })

        rb_type = "BPF_PERF_OUTPUT(events)" if active_engine == "bcc" else "BPF_MAP_TYPE_RINGBUF(rb)"
        return jsonify(
            {
                "mode": active_mode,
                "engine": active_engine,
                "lsm_active": lsm_active,
                "filtering_enabled": filtering_enabled,
                "in_kernel_blocking": in_kernel_blocking,
                "in_kernel_kill": in_kernel_kill,
                "events_filtered": events_filtered,
                "in_kernel_blocks": in_kernel_blocks,
                "in_kernel_kills": in_kernel_kills,
                "ebpf_available": ebpf_ok,
                "mode_reason": active_mode_reason,
                "host_os": f"{platform.system()} {platform.release()}",
                "kernel_release": platform.release(),
                "active_sessions": active_session_count,
                "hooks": hooks,
                "tracked_pids": tracked_snapshot,
                "ring_buffer": {
                    "type": rb_type,
                    "scratch_map": "BPF_PERCPU_ARRAY(kernel_stats / path_scratch)",
                    "max_tracked_pids": 4096,
                    "tracked_count": len(tracked_snapshot),
                    "events_processed": events_processed,
                    "events_filtered": events_filtered,
                    "in_kernel_blocks": in_kernel_blocks,
                    "in_kernel_kills": in_kernel_kills,
                    "events_per_sec": round(rate_5s, 2),
                    "utilization_pct": util_pct,
                    "dropped_events": dropped_events,
                },
            }
        )

    @app.post("/api/kernel/config")
    def api_kernel_config() -> tuple[Response, int]:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not any(
            k in payload for k in ("filtering_enabled", "in_kernel_blocking", "in_kernel_kill", "ignore_pid")
        ):
            return jsonify({"error": "Provide filtering_enabled, in_kernel_blocking, in_kernel_kill, or ignore_pid"}), 400

        flt_opt: bool | None = None
        blk_opt: bool | None = None
        kill_opt: bool | None = None
        ign_opt: int | None = None
        if "filtering_enabled" in payload:
            flt_opt = bool(payload["filtering_enabled"])
        if "in_kernel_blocking" in payload:
            blk_opt = bool(payload["in_kernel_blocking"])
        if "in_kernel_kill" in payload:
            kill_opt = bool(payload["in_kernel_kill"])
        if "ignore_pid" in payload and payload["ignore_pid"] not in (None, ""):
            try:
                ign_opt = int(payload["ignore_pid"])
                if ign_opt <= 0:
                    return jsonify({"error": "ignore_pid must be a positive integer"}), 400
            except (TypeError, ValueError):
                return jsonify({"error": "ignore_pid must be an integer"}), 400

        with state_lock:
            if flt_opt is not None:
                kernel_state["filtering_enabled"] = flt_opt
            if blk_opt is not None:
                kernel_state["in_kernel_blocking"] = blk_opt
            if kill_opt is not None:
                kernel_state["in_kernel_kill"] = kill_opt
            active_cols = list(collectors.values())
            resp_body = {
                "ok": True,
                "engine": kernel_state["engine"],
                "lsm_active": kernel_state["lsm_active"],
                "filtering_enabled": kernel_state["filtering_enabled"],
                "in_kernel_blocking": kernel_state["in_kernel_blocking"],
                "in_kernel_kill": kernel_state["in_kernel_kill"],
                "events_filtered": kernel_state["events_filtered"],
                "in_kernel_blocks": kernel_state["in_kernel_blocks"],
                "in_kernel_kills": kernel_state["in_kernel_kills"],
            }

        for col in active_cols:
            col.update_kernel_config(
                filtering_enabled=flt_opt,
                in_kernel_blocking=blk_opt,
                in_kernel_kill=kill_opt,
                ignore_pid=ign_opt,
            )

        socketio.emit("kernel_config_updated", resp_body)
        return jsonify(resp_body), 200

    # ── REST API: Built-in eBPF Overhead Benchmark ──────────────────────────
    @app.post("/api/benchmark/run")
    def api_benchmark_run() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        try:
            iterations = int(payload.get("iterations", 50_000))
        except (TypeError, ValueError):
            return jsonify({"error": "iterations must be an integer"}), 400
        result = run_overhead_benchmark(iterations=iterations, mode=active_mode)
        return jsonify(result), 200

    # ── REST API: Canary / Honeypot Tripwires ───────────────────────────────
    @app.get("/api/canaries")
    def api_canaries_get() -> Response:
        return jsonify(canary_manager.get_status())

    @app.post("/api/canaries/toggle")
    def api_canaries_toggle() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        armed_opt = bool(payload["armed"]) if "armed" in payload else None
        status = canary_manager.toggle(armed=armed_opt)
        if status["armed"]:
            with state_lock:
                active_cols = list(collectors.values())
            for col in active_cols:
                for p in status.get("watched_paths", []):
                    col.push_block_target(p)
        socketio.emit("canaries_updated", status)
        return jsonify({"ok": True, **status}), 200

    @app.post("/api/canaries/simulate")
    def api_canaries_simulate() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        syscall = str(payload.get("syscall") or "openat").strip().lower()
        if syscall not in ("openat", "unlinkat"):
            syscall = "openat"
        if not canary_manager.armed:
            canary_manager.arm()

        req_sid = str(payload.get("session_id") or "").strip()
        if req_sid and db.get_session(req_sid):
            sid = req_sid
        else:
            with state_lock:
                last_sid = kernel_state.get("last_session_id")
            if last_sid and db.get_session(str(last_sid)):
                sid = str(last_sid)
            else:
                created = db.create_session(
                    command="canary-tripwire-sim",
                    target_pid=48200,
                    profile="strict",
                    mode=active_mode,
                    auto_freeze=False,
                )
                sid = created["id"]
                with state_lock:
                    kernel_state["last_session_id"] = sid

        sim_pid = 48200
        controller.register(sim_pid, mock=True)
        raw_evt: dict[str, Any] = {
            "timestamp": _utc_now_iso(),
            "timestamp_ms": int(time.time() * 1000),
            "pid": sim_pid,
            "ppid": 1,
            "comm": "canary_probe",
            "category": "delete" if syscall == "unlinkat" else "file",
            "syscall": syscall,
            "target": "/tmp/.aegis_canary_id_rsa",
            "details": {"flags": 0 if syscall == "unlinkat" else "O_RDONLY", "simulated": True},
        }
        with state_lock:
            kill_on = bool(kernel_state["in_kernel_kill"])
            blk_on = bool(kernel_state["in_kernel_blocking"])
            auto_freeze_on = bool(payload.get("auto_freeze", kernel_state.get("auto_freeze", False)))

        if kill_on:
            raw_evt["in_kernel_killed"] = True
            raw_evt["blocked_in_kernel"] = True
            raw_evt["block_method"] = "SIGKILL"
            _on_kernel_stats({"delta_kills": 1, "delta_blocks": 1})
            controller.kill(sim_pid)
        elif blk_on or auto_freeze_on:
            raw_evt["blocked_in_kernel"] = True
            raw_evt["block_method"] = "SIGSTOP"
            _on_kernel_stats({"delta_blocks": 1})
            controller.pause(sim_pid)

        engine = rule_store.clone_for_profile("strict")
        evaluated = engine.evaluate(raw_evt)
        _on_event(sid, evaluated)
        stored_list = db.get_events(sid)
        stored_evt = stored_list[-1] if stored_list else evaluated
        if not kill_on and auto_freeze_on:
            _on_freeze(sid, stored_evt)
        return jsonify({"ok": True, "session_id": sid, "event": stored_evt, "canaries": canary_manager.get_status()}), 200

    # ── REST API: Sensor Self-Protection Watchdog ───────────────────────────
    @app.get("/api/watchdog/status")
    def api_watchdog_status() -> Response:
        watchdog.check_rules_integrity()
        return jsonify(watchdog.get_status())

    @app.post("/api/watchdog/simulate-tamper")
    def api_watchdog_simulate_tamper() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        kind = str(payload.get("kind") or "rules_yaml").strip().lower()
        alert = watchdog.simulate_tamper(kind=kind)
        sim_pid = int(alert.get("pid") or 49152)
        controller.register(sim_pid, mock=True)

        req_sid = str(payload.get("session_id") or "").strip()
        target_sid = None
        if req_sid and db.get_session(req_sid):
            target_sid = req_sid
        else:
            with state_lock:
                last_sid = kernel_state.get("last_session_id")
            if last_sid and db.get_session(str(last_sid)):
                target_sid = str(last_sid)

        with state_lock:
            kill_on = bool(kernel_state["in_kernel_kill"])
            blk_on = bool(kernel_state["in_kernel_blocking"])
            auto_freeze_on = bool(payload.get("auto_freeze", kernel_state.get("auto_freeze", False)))

        proc_state_msg = None
        if kill_on:
            alert["in_kernel_killed"] = True
            alert["blocked_in_kernel"] = True
            alert["block_method"] = "SIGKILL"
            _on_kernel_stats({"delta_kills": 1, "delta_blocks": 1})
            controller.kill(sim_pid)
            proc_state_msg = {"session_id": target_sid, "pid": sim_pid, "state": "killed", "signal": "SIGKILL", "reason": "in_kernel_kill"}
        elif blk_on or auto_freeze_on:
            alert["blocked_in_kernel"] = True
            alert["block_method"] = "SIGSTOP"
            _on_kernel_stats({"delta_blocks": 1})
            controller.pause(sim_pid)
            proc_state_msg = {"session_id": target_sid, "pid": sim_pid, "state": "paused", "signal": "SIGSTOP", "reason": "auto_freeze"}

        watchdog.update_latest_alert(alert)

        if target_sid:
            stored = db.add_event(target_sid, alert)
            summary = db.get_session_summary(target_sid)
            hits_snapshot = _record_kernel_event(target_sid, stored)
            socketio.emit(
                "telemetry_event",
                {
                    "session_id": target_sid,
                    "event": stored,
                    "summary": summary,
                    "kernel_hits": hits_snapshot,
                },
            )
            alert = stored
        if proc_state_msg:
            socketio.emit("process_state", proc_state_msg)
        if not kill_on and auto_freeze_on:
            _on_freeze(str(target_sid or ""), alert)
        webhook_dispatcher.dispatch_async(alert, containment="SENSOR SELF-PROTECTION", force=True)
        status = watchdog.get_status()
        socketio.emit("sensor_tamper", {"alert": alert, "watchdog": status})
        return jsonify({"ok": True, "alert": alert, "watchdog": status}), 200

    @app.post("/api/watchdog/ack")
    def api_watchdog_ack() -> tuple[Response, int]:
        status = watchdog.acknowledge()
        socketio.emit("sensor_tamper_cleared", status)
        return jsonify({"ok": True, "watchdog": status}), 200

    # ── REST API: Sessions & Controls ───────────────────────────────────────
    @app.post("/api/session/start")
    def api_session_start() -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        demo = bool(payload.get("demo", False))
        scenario = str(payload.get("scenario") or "").strip().lower() or None
        if scenario and scenario not in SCENARIOS and scenario != "clean_calculator":
            valid = ", ".join(list(SCENARIOS) + ["clean_calculator"])
            return jsonify({"error": f"Unknown scenario '{scenario}'. Valid: {valid}"}), 400

        command = str(payload.get("command") or "").strip()
        raw_pid = payload.get("pid")
        target_pid: int | None = None
        if raw_pid not in (None, ""):
            try:
                target_pid = int(raw_pid)
            except (TypeError, ValueError):
                return jsonify({"error": "Invalid PID; expected integer"}), 400

        if scenario == "clean_calculator" and not command:
            command = "python3 demo/clean_calculator.py"
        elif scenario and not command:
            command = SCENARIOS[scenario]["script"]
        elif demo and not command:
            command = SCENARIOS["credential_stealer"]["script"]
            scenario = scenario or "credential_stealer"

        if not command and target_pid is None:
            return jsonify({"error": "Provide a command, PID, scenario, or set demo=true"}), 400

        profile = str(payload.get("profile") or "strict")
        auto_freeze = bool(payload.get("auto_freeze", False))
        req_delay = payload.get("step_delay", step_delay)
        try:
            delay_val = max(0.0, float(req_delay))
        except (TypeError, ValueError):
            delay_val = step_delay
        try:
            speed_val = max(0.25, min(4.0, float(payload.get("speed", 1.0))))
        except (TypeError, ValueError):
            speed_val = 1.0

        try:
            session_rules = rule_store.clone_for_profile(profile)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        session = db.create_session(
            command=command or f"attach:{target_pid}",
            target_pid=target_pid,
            profile=profile,
            mode=active_mode,
            auto_freeze=auto_freeze,
        )
        session_id = session["id"]

        with state_lock:
            kernel_state["auto_freeze"] = auto_freeze
            flt_now = bool(kernel_state["filtering_enabled"])
            blk_now = bool(kernel_state["in_kernel_blocking"])
            kill_now = bool(kernel_state["in_kernel_kill"])

        collector = EventCollector(
            session_id=session_id,
            command=command or None,
            target_pid=target_pid,
            rule_engine=session_rules,
            controller=controller,
            on_event=_on_event,
            on_freeze=_on_freeze,
            on_complete=_on_complete,
            on_kernel_stats=_on_kernel_stats,
            mock=(active_mode == "mock"),
            auto_freeze=auto_freeze,
            filtering_enabled=flt_now,
            in_kernel_blocking=blk_now,
            in_kernel_kill=kill_now,
            demo=demo,
            scenario=scenario,
            step_delay=delay_val,
            speed=speed_val,
        )
        with state_lock:
            collectors[session_id] = collector
        socketio.emit("session_started", {"session": session, "scenario": scenario, "speed": speed_val})
        collector.start()

        return jsonify({"session": session, "mode": active_mode, "scenario": scenario, "speed": speed_val}), 201

    @app.post("/api/session/<session_id>/speed")
    def api_session_speed(session_id: str) -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        try:
            speed_val = float(payload.get("speed", 1.0))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid speed; expected number (0.5, 1, or 2)"}), 400
        if speed_val <= 0 or speed_val > 4.0:
            return jsonify({"error": "Speed must be between 0.25 and 4.0"}), 400

        session = db.get_session(session_id)
        if not session:
            return jsonify({"error": "Session not found"}), 404
        with state_lock:
            collector = collectors.get(session_id)
        applied = collector.set_speed(speed_val) if collector else max(0.25, min(4.0, speed_val))
        return jsonify({"session_id": session_id, "speed": applied, "active": collector is not None}), 200

    @app.get("/api/process/<int:pid>/internals")
    def api_process_internals(pid: int) -> Response:
        session_id = request.args.get("session_id")
        events: list[dict[str, Any]] = []
        if session_id:
            events = db.get_events(session_id)
        else:
            with state_lock:
                last_sid = kernel_state.get("last_session_id")
            if last_sid:
                events = db.get_events(str(last_sid))
        data = controller.inspect_process_internals(pid, events=events, mode=active_mode)
        return jsonify(data)

    @app.get("/api/sessions/diff")
    def api_sessions_diff() -> tuple[Response, int]:
        preset = str(request.args.get("preset") or "").strip().lower()
        baseline_id = str(request.args.get("baseline") or "").strip()
        target_id = str(request.args.get("target") or "").strip()

        if preset == "clean_vs_infected" or (not baseline_id and not target_id):
            baseline_bundle = get_clean_calculator_baseline()
            malicious = [s for s in db.list_sessions() if s.get("risk_level") == "MALICIOUS"]
            if malicious:
                target_bundle = db.export_json(malicious[0]["id"]) or get_infected_calculator_preset()
            else:
                target_bundle = get_infected_calculator_preset()
            return jsonify(compute_session_diff(baseline_bundle, target_bundle)), 200

        if not baseline_id or baseline_id in ("clean", "clean-baseline"):
            baseline_bundle = get_clean_calculator_baseline()
        else:
            loaded_b = db.export_json(baseline_id)
            if not loaded_b:
                return jsonify({"error": f"Baseline session '{baseline_id}' not found"}), 404
            baseline_bundle = loaded_b

        if target_id == "infected-preset":
            target_bundle = get_infected_calculator_preset()
        else:
            loaded_t = db.export_json(target_id)
            if not loaded_t:
                return jsonify({"error": f"Target session '{target_id}' not found"}), 404
            target_bundle = loaded_t

        return jsonify(compute_session_diff(baseline_bundle, target_bundle)), 200

    @app.post("/api/session/<session_id>/stop")
    def api_session_stop(session_id: str) -> tuple[Response, int]:
        with state_lock:
            collector = collectors.get(session_id)
        if not collector:
            session = db.get_session(session_id)
            if not session:
                return jsonify({"error": "Session not found"}), 404
            return jsonify({"session": session, "stopped": False}), 200
        collector.stop()
        return jsonify({"session_id": session_id, "stopped": True}), 200

    @app.post("/api/session/<session_id>/auto-freeze")
    def api_session_auto_freeze(session_id: str) -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        enabled = bool(payload.get("enabled", False))
        session = db.update_session(session_id, auto_freeze=enabled)
        if not session:
            return jsonify({"error": "Session not found"}), 404
        with state_lock:
            kernel_state["auto_freeze"] = enabled
            collector = collectors.get(session_id)
        if collector:
            collector.set_auto_freeze(enabled)
        return jsonify({"session": session, "auto_freeze": enabled}), 200

    @app.post("/api/process/<int:pid>/<action>")
    def api_process_action(pid: int, action: str) -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        session_id = payload.get("session_id")
        allow_remaining = bool(payload.get("allow_remaining", False))

        try:
            result = controller.execute(pid, action)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        if action.lower() == "resume" and allow_remaining:
            with state_lock:
                targets = (
                    [collectors[session_id]]
                    if (session_id and session_id in collectors)
                    else list(collectors.values())
                )
            for col in targets:
                col.allow_pid(pid)

        socketio.emit(
            "process_state",
            {
                "session_id": session_id,
                "pid": pid,
                "state": result.get("state", "unknown"),
                "action": action.lower(),
                "signal": result.get("signal", ""),
            },
        )
        return jsonify(result), (200 if result.get("ok") else 409)

    @app.get("/api/sessions")
    def api_list_sessions() -> Response:
        return jsonify({"sessions": db.list_sessions()})

    @app.get("/api/sessions/<session_id>/events")
    def api_session_events(session_id: str) -> tuple[Response, int]:
        session = db.get_session(session_id)
        if not session:
            return jsonify({"error": "Session not found"}), 404
        category = request.args.get("category")
        severity = request.args.get("severity")
        events = db.get_events(session_id, category=category, severity=severity)
        summary = db.get_session_summary(session_id)
        return jsonify({"session": session, "events": events, "summary": summary}), 200

    @app.get("/api/sessions/<session_id>/export")
    def api_session_export(session_id: str) -> Any:
        fmt = str(request.args.get("format", "html")).lower()
        if fmt == "json":
            bundle = db.export_json(session_id)
            if not bundle:
                return jsonify({"error": "Session not found"}), 404
            resp = jsonify(bundle)
            resp.headers["Content-Disposition"] = f'attachment; filename="aegis-report-{session_id}.json"'
            return resp

        html_doc = db.export_html(session_id)
        if not html_doc:
            return jsonify({"error": "Session not found"}), 404
        return Response(
            html_doc,
            status=200,
            mimetype="text/html",
            headers={"Content-Disposition": f'inline; filename="aegis-report-{session_id}.html"'},
        )

    @app.get("/api/sessions/<session_id>/bundle")
    def api_session_bundle(session_id: str) -> Any:
        if session_id in ("clean-baseline", "clean"):
            bundle = get_clean_calculator_baseline()
            html_doc = f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>AEGIS Baseline {session_id}</title></head><body><h1>AEGIS Baseline Report ({session_id})</h1><p>{len(bundle['events'])} benign events.</p></body></html>"
        elif session_id == "infected-preset":
            bundle = get_infected_calculator_preset()
            html_doc = f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>AEGIS Preset {session_id}</title></head><body><h1>AEGIS Infected Preset ({session_id})</h1><p>{len(bundle['events'])} events.</p></body></html>"
        else:
            bundle = db.export_json(session_id)
            if not bundle:
                return jsonify({"error": "Session not found"}), 404
            html_doc = db.export_html(session_id) or ""

        session_obj = bundle["session"]
        events = bundle.get("events", [])
        unique_pids = sorted({int(e.get("pid", 0)) for e in events if int(e.get("pid", 0)) > 0})
        pcb_snapshots = {
            str(pid): controller.inspect_process_internals(pid, events=events, mode=active_mode)
            for pid in unique_pids
        }

        telemetry_payload = {
            "generated_at": _utc_now_iso(),
            "report_version": "3.5",
            "session": session_obj,
            "summary": bundle.get("summary", {}),
            "kill_chain": bundle.get("kill_chain", []),
            "pcb_snapshots": pcb_snapshots,
            "events": events,
        }
        telemetry_bytes = json.dumps(telemetry_payload, indent=2, default=str).encode("utf-8")
        html_bytes = html_doc.encode("utf-8")

        peak_event = next((e for e in reversed(events) if e.get("severity") == "CRITICAL"), events[-1] if events else {"pid": 0, "comm": "none", "syscall": "none", "target": ""})
        peak_pid = int(peak_event.get("pid", 0))
        triage_verdict = triage_analyzer._heuristic_analyze(
            event=peak_event,
            surrounding_events=events[-10:],
            process_tree=[f"PID {p}" for p in unique_pids[:6]],
            pcb=pcb_snapshots.get(str(peak_pid), {}),
        )
        baseline_info = generate_baseline_profile(session_obj, events)
        policy_doc = {
            "generated_at": _utc_now_iso(),
            "session_id": session_id,
            "triage_verdict": {
                "mode": "heuristic",
                "risk_score": triage_verdict.get("risk_score"),
                "risk_justification": triage_verdict.get("risk_justification"),
                "summary": triage_verdict.get("summary"),
                "attack_narrative": triage_verdict.get("attack_narrative"),
            },
            "recommended_rule_yaml": triage_verdict.get("recommended_rule_yaml"),
            "baseline_profile": yaml.safe_load(baseline_info["baseline_yaml"]),
            "seccomp_profile": baseline_info["seccomp_json"],
        }
        policy_bytes = yaml.safe_dump(policy_doc, sort_keys=False).encode("utf-8")

        entries = [
            ("incident_report.html", html_bytes),
            ("telemetry.json", telemetry_bytes),
            ("triage_and_policy.yaml", policy_bytes),
        ]
        manifest_lines = [
            f"{hashlib.sha256(content).hexdigest()}  {fname}"
            for fname, content in entries
        ]
        manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname, content in entries:
                zf.writestr(fname, content)
            zf.writestr("MANIFEST.sha256", manifest_bytes)
        buf.seek(0)

        return Response(
            buf.getvalue(),
            status=200,
            mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="aegis-evidence-{session_id}.zip"'},
        )

    # ── Socket.IO Handlers ──────────────────────────────────────────────────
    @socketio.on("connect")
    def handle_connect() -> None:
        descriptions = {
            name: str(cfg.get("description", ""))
            for name, cfg in rule_store.profiles.items()
        }
        emit(
            "server_status",
            {
                "version": "3.0",
                "mode": active_mode,
                "engine": active_engine,
                "ebpf_available": ebpf_ok,
                "mode_reason": active_mode_reason,
                "profiles": descriptions,
                "scenarios": list(SCENARIOS.values()),
            },
        )

    @socketio.on("freeze_decision")
    def handle_freeze_decision(data: Any) -> None:
        if not isinstance(data, dict):
            return
        try:
            pid = int(data.get("pid", 0))
        except (TypeError, ValueError):
            return
        if pid <= 0:
            return
        action = str(data.get("action", "resume")).lower()
        session_id = data.get("session_id")
        allow_remaining = bool(data.get("allow_remaining", True))

        if action not in ("resume", "kill"):
            return
        if action == "resume" and allow_remaining:
            with state_lock:
                targets = (
                    [collectors[session_id]]
                    if (session_id and session_id in collectors)
                    else list(collectors.values())
                )
            for col in targets:
                col.allow_pid(pid)

        result = controller.execute(pid, action)
        socketio.emit(
            "process_state",
            {
                "session_id": session_id,
                "pid": pid,
                "state": result.get("state", "unknown"),
                "action": action,
                "signal": result.get("signal", ""),
            },
        )

    return app, socketio


def run_server(
    host: str = "127.0.0.1",
    port: int = 5050,
    mock_mode: bool | None = None,
    db_path: str | Path | None = None,
) -> None:
    """Start the Flask-SocketIO server."""
    app, socketio = create_app(db_path=db_path, mock_mode=mock_mode)
    mode = app.extensions["xray_mode"]
    print(f"[AEGIS] Starting web dashboard on http://{host}:{port} (mode={mode})")
    socketio.run(app, host=host, port=port, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)
