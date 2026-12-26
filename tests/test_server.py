"""Integration tests for Flask REST API, mock streaming, and Socket.IO Auto-Freeze."""

from __future__ import annotations

import time
from pathlib import Path

from src.server import create_app


def test_health_profiles_and_index(tmp_path: Path) -> None:
    import re

    app, _ = create_app(db_path=tmp_path / "srv.db", mock_mode=True, step_delay=0.01)
    client = app.test_client()

    idx = client.get("/")
    assert idx.status_code == 200
    html_text = idx.data.decode("utf-8")
    assert "AEGIS" in html_text
    assert "Autonomous eBPF Guard &amp; Inspection System" in html_text
    assert 'id="root"' in html_text

    css_matches = re.findall(r'href="(/assets/[^"]+\.css)"', html_text)
    js_matches = re.findall(r'src="(/assets/[^"]+\.js)"', html_text)
    assert css_matches, "Expected compiled Vite CSS bundle link in index.html"
    assert js_matches, "Expected compiled Vite JS bundle script in index.html"

    css = client.get(css_matches[0])
    assert css.status_code == 200
    css_low = css.data.decode("utf-8").lower()
    assert "#09090b" in css_low
    assert "#f59e0b" in css_low
    assert "tabular-nums" in css_low
    assert "backdrop-filter" in css_low
    assert "border-beam" in css_low

    js = client.get(js_matches[0])
    assert js.status_code == 200
    assert b"FREEZE_PROMPT" in js.data
    assert b"telemetry_event" in js.data
    assert b"DIR BURST" in js.data
    assert b"killChainStepper" in js.data

    assert client.get("/api/does-not-exist").status_code == 404

    health = client.get("/api/health").get_json()
    assert health["status"] == "ok"
    assert health["version"] == "3.0"
    assert health["mode"] == "mock"

    profiles = client.get("/api/profiles").get_json()
    assert "strict" in profiles["profiles"]
    assert "dev" in profiles["profiles"]
    assert "ransomware_watch" in profiles["profiles"]


def test_demo_session_streaming_and_export(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "demo.db", mock_mode=True, step_delay=0.01)
    client = app.test_client()

    start_resp = client.post(
        "/api/session/start",
        json={"demo": True, "profile": "strict", "auto_freeze": False, "step_delay": 0.01},
    )
    assert start_resp.status_code == 201
    sid = start_resp.get_json()["session"]["id"]

    # Wait for deterministic 15-event mock demo to finish.
    deadline = time.time() + 5.0
    events = []
    while time.time() < deadline:
        data = client.get(f"/api/sessions/{sid}/events").get_json()
        events = data["events"]
        if data["session"]["status"] != "running":
            break
        time.sleep(0.05)

    assert len(events) == 15
    assert data["summary"]["critical_alerts"] >= 3
    assert data["summary"]["risk_level"] == "MALICIOUS"

    # Exports
    html_export = client.get(f"/api/sessions/{sid}/export?format=html")
    assert html_export.status_code == 200
    assert b"AEGIS" in html_export.data
    assert b"Autonomous eBPF Guard &amp; Inspection System" in html_export.data

    json_export = client.get(f"/api/sessions/{sid}/export?format=json")
    assert json_export.status_code == 200
    assert json_export.get_json()["summary"]["total_events"] == 15

    # Missing session returns 404
    assert client.get("/api/sessions/nonexistent/events").status_code == 404
    assert client.get("/api/sessions/nonexistent/export").status_code == 404


def test_process_controls_and_invalid_action(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "ctrl.db", mock_mode=True, step_delay=0.01)
    client = app.test_client()
    controller = app.extensions["xray_controller"]
    controller.register(99999, mock=True)

    pause_resp = client.post("/api/process/99999/pause")
    assert pause_resp.status_code == 200
    assert pause_resp.get_json()["state"] == "paused"

    resume_resp = client.post("/api/process/99999/resume")
    assert resume_resp.status_code == 200
    assert resume_resp.get_json()["state"] == "running"

    kill_resp = client.post("/api/process/99999/kill")
    assert kill_resp.status_code == 200
    assert kill_resp.get_json()["state"] == "killed"

    bad_resp = client.post("/api/process/99999/explodeme")
    assert bad_resp.status_code == 400


def test_socketio_stream_and_auto_freeze_prompt(tmp_path: Path) -> None:
    app, socketio = create_app(db_path=tmp_path / "sio.db", mock_mode=True, step_delay=0.01)
    http_client = app.test_client()
    sio_client = socketio.test_client(app)
    assert sio_client.is_connected()

    # Drain initial server_status event
    initial = sio_client.get_received()
    assert any(msg["name"] == "server_status" for msg in initial)

    start_resp = http_client.post(
        "/api/session/start",
        json={"demo": True, "profile": "strict", "auto_freeze": True, "step_delay": 0.01},
    )
    assert start_resp.status_code == 201
    sid = start_resp.get_json()["session"]["id"]

    # Wait for FREEZE_PROMPT to fire on first CRITICAL event
    freeze_msg = None
    telemetry_count = 0
    deadline = time.time() + 5.0
    while time.time() < deadline and freeze_msg is None:
        received = sio_client.get_received()
        for msg in received:
            if msg["name"] == "telemetry_event":
                telemetry_count += 1
            elif msg["name"] == "FREEZE_PROMPT":
                freeze_msg = msg["args"][0]
        if freeze_msg is None:
            time.sleep(0.05)

    assert freeze_msg is not None
    assert freeze_msg["session_id"] == sid
    assert freeze_msg["severity"] == "CRITICAL"
    assert freeze_msg.get("mitre_tag")
    assert telemetry_count >= 1

    # Kill frozen PID to terminate session cleanly
    http_client.post(
        f"/api/process/{freeze_msg['pid']}/kill",
        json={"session_id": sid},
    )
    deadline = time.time() + 3.0
    while time.time() < deadline:
        sess = http_client.get(f"/api/sessions/{sid}/events").get_json()["session"]
        if sess["status"] != "running":
            break
        time.sleep(0.05)

    assert sess["status"] in ("killed", "stopped", "completed")
    sio_client.disconnect()


def test_scenarios_and_kernel_status(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "v2_scen.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    scens = client.get("/api/scenarios").get_json()["scenarios"]
    ids = {s["id"] for s in scens}
    assert {"credential_stealer", "ransomware_burst", "reverse_shell", "fileless_malware", "iouring_stealth"} == ids

    # Scenario B: Ransomware Burst (22 rapid unlinkat deletions)
    r_start = client.post(
        "/api/session/start",
        json={"scenario": "ransomware_burst", "profile": "ransomware_watch", "step_delay": 0.005},
    )
    assert r_start.status_code == 201
    r_sid = r_start.get_json()["session"]["id"]

    deadline = time.time() + 5.0
    r_data = {}
    while time.time() < deadline:
        r_data = client.get(f"/api/sessions/{r_sid}/events").get_json()
        if r_data["session"]["status"] != "running":
            break
        time.sleep(0.04)

    assert r_data["summary"]["deletions"] >= 20
    assert r_data["summary"]["risk_level"] == "MALICIOUS"
    assert any(e.get("mitre_tag") == "T1486 Data Encrypted for Impact" for e in r_data["events"])

    # Scenario C: Reverse Shell (multi-level tree)
    c_start = client.post(
        "/api/session/start",
        json={"scenario": "reverse_shell", "profile": "strict", "step_delay": 0.005},
    )
    assert c_start.status_code == 201
    c_sid = c_start.get_json()["session"]["id"]

    deadline = time.time() + 5.0
    c_data = {}
    while time.time() < deadline:
        c_data = client.get(f"/api/sessions/{c_sid}/events").get_json()
        if c_data["session"]["status"] != "running":
            break
        time.sleep(0.04)

    assert len(c_data["summary"]["processes"]) >= 3
    assert any("T1059.004" in (e.get("mitre_tag") or "") for e in c_data["events"])

    # Kernel status inspector reflects live hits and 0 dropped events
    kstatus = client.get("/api/kernel/status").get_json()
    assert kstatus["ring_buffer"]["events_processed"] >= 35
    assert kstatus["ring_buffer"]["dropped_events"] == 0
    hook_map = {h["key"]: h for h in kstatus["hooks"]}
    assert hook_map["unlinkat"]["hits"] >= 20
    assert hook_map["execve"]["hits"] >= 3
    assert len(kstatus["tracked_pids"]) >= 3

    # Unknown scenario returns 400
    assert client.post("/api/session/start", json={"scenario": "unknown"}).status_code == 400


def test_rules_studio_endpoints(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "rules_api.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    rules_resp = client.get("/api/rules").get_json()
    assert rules_resp["total_count"] >= 15

    # Toggle existing rule off & verify 404 on unknown
    t_resp = client.post("/api/rules/toggle", json={"rule_id": "strict:sensitive_path_warning", "enabled": False})
    assert t_resp.status_code == 200
    assert t_resp.get_json()["rule"]["enabled"] is False
    assert client.post("/api/rules/toggle", json={"rule_id": "does:not_exist"}).status_code == 404

    # Add custom rule & validation 400
    bad_add = client.post("/api/rules/add", json={"pattern": "", "syscall": "openat"})
    assert bad_add.status_code == 400

    add_resp = client.post(
        "/api/rules/add",
        json={
            "name": "Watch Invoice Logs",
            "pattern": "xray_calc_sandbox",
            "syscall": "openat",
            "severity": "CRITICAL",
            "mitre_tag": "T1005 Custom Local",
            "profile": "strict",
        },
    )
    assert add_resp.status_code == 201
    created_id = add_resp.get_json()["rule"]["id"]

    # Run a credential_stealer session and verify custom rule fires live
    s_resp = client.post(
        "/api/session/start",
        json={"scenario": "credential_stealer", "profile": "strict", "step_delay": 0.005},
    )
    sid = s_resp.get_json()["session"]["id"]
    deadline = time.time() + 5.0
    data = {}
    while time.time() < deadline:
        data = client.get(f"/api/sessions/{sid}/events").get_json()
        if data["session"]["status"] != "running":
            break
        time.sleep(0.04)

    assert any(e["rule_matched"] == created_id for e in data["events"])


def test_process_internals_pcb_and_fds(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "pcb.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    s_resp = client.post(
        "/api/session/start",
        json={"scenario": "credential_stealer", "profile": "strict", "step_delay": 0.005},
    )
    sid = s_resp.get_json()["session"]["id"]
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if client.get(f"/api/sessions/{sid}/events").get_json()["session"]["status"] != "running":
            break
        time.sleep(0.04)

    pcb = client.get(f"/api/process/41020/internals?session_id={sid}").get_json()
    assert pcb["pid"] == 41020
    assert pcb["uid"] == 1000
    assert pcb["rss_mb"] > 0
    assert pcb["threads"] >= 1
    assert pcb["fd_count"] >= 4
    assert pcb["state_code"] == "R"
    assert any("fake_id_rsa" in fd["target"] for fd in pcb["fds"])

    # Pausing transitions state_code -> T; killing transitions -> Z
    client.post("/api/process/41020/pause")
    assert client.get(f"/api/process/41020/internals?session_id={sid}").get_json()["state_code"] == "T"
    client.post("/api/process/41020/kill")
    assert client.get(f"/api/process/41020/internals?session_id={sid}").get_json()["state_code"] == "Z"


def test_session_diff_endpoint_and_playback_speed(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "diff_speed.db", mock_mode=True, step_delay=0.02)
    client = app.test_client()

    # Built-in preset works with empty DB
    preset = client.get("/api/sessions/diff?preset=clean_vs_infected").get_json()
    assert preset["deltas"]["critical_alerts"] >= 1
    assert preset["baseline"]["summary"]["risk_level"] == "SAFE"

    # Launch with explicit speed=2.0 and adjust dynamically
    s_resp = client.post(
        "/api/session/start",
        json={"scenario": "clean_calculator", "profile": "strict", "speed": 2.0, "step_delay": 0.02},
    )
    assert s_resp.status_code == 201
    assert s_resp.get_json()["speed"] == 2.0
    sid = s_resp.get_json()["session"]["id"]

    sp_resp = client.post(f"/api/session/{sid}/speed", json={"speed": 0.5})
    assert sp_resp.status_code == 200
    assert sp_resp.get_json()["speed"] == 0.5
    assert client.post(f"/api/session/{sid}/speed", json={"speed": 99}).status_code == 400

    # Wait for clean session to finish, then diff clean vs infected preset
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if client.get(f"/api/sessions/{sid}/events").get_json()["session"]["status"] != "running":
            break
        time.sleep(0.04)

    custom_diff = client.get(f"/api/sessions/diff?baseline={sid}&target=infected-preset").get_json()
    assert custom_diff["deltas"]["hidden_child_processes"] == 2
    assert client.get("/api/sessions/diff?baseline=missing&target=infected-preset").status_code == 404


def test_socketio_version_and_malformed_freeze_decision(tmp_path: Path) -> None:
    app, socketio = create_app(db_path=tmp_path / "sio_hardening.db", mock_mode=True, step_delay=0.01)
    client = app.test_client()
    health_version = client.get("/api/health").get_json()["version"]

    sio_client = socketio.test_client(app)
    assert sio_client.is_connected()
    received = sio_client.get_received()
    status_msgs = [m for m in received if m["name"] == "server_status"]
    assert status_msgs
    assert status_msgs[0]["args"][0]["version"] == health_version == "3.0"

    # Malformed freeze_decision payloads must be ignored safely without raising.
    sio_client.emit("freeze_decision", {"pid": "not-a-number", "action": "kill"})
    sio_client.emit("freeze_decision", {"pid": -5, "action": "kill"})
    sio_client.emit("freeze_decision", "invalid-non-dict")
    assert sio_client.is_connected()
    sio_client.disconnect()


