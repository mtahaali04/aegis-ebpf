"""Phase 4 tests: Canary Tripwires, Sensor Self-Protection Watchdog, and Containment Cleanup."""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

from src.canary import CanaryManager
from src.rules import RuleEngine, RuleStore
from src.server import create_app
from src.watchdog import SensorWatchdog

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_RULES_PATH = ROOT_DIR / "src" / "rules.yaml"


def _copy_rules(tmp_path: Path) -> Path:
    dest = tmp_path / "rules.yaml"
    shutil.copyfile(SRC_RULES_PATH, dest)
    return dest


def test_canary_manager_deploy_match_and_cleanup(tmp_path: Path) -> None:
    mgr = CanaryManager(base_dir=tmp_path / "canaries")
    assert mgr.armed is False
    assert mgr.get_watched_paths() == []
    assert mgr.matches("/tmp/.aegis_canary_id_rsa") is None

    armed_status = mgr.arm()
    assert armed_status["armed"] is True
    assert len(armed_status["files"]) == 2
    for f in armed_status["files"]:
        p = Path(f["path"])
        assert p.is_file()
        assert f["deployed"] is True
        assert f["sha256"]

    assert mgr.matches("/tmp/.aegis_canary_id_rsa") is not None
    assert mgr.matches("/tmp/.aegis_canary_aws_creds") is not None
    assert mgr.matches(str(tmp_path / "canaries" / ".aegis_canary_id_rsa")) is not None
    assert mgr.matches("/tmp/ordinary.txt") is None

    disarmed_status = mgr.disarm()
    assert disarmed_status["armed"] is False
    assert mgr.get_watched_paths() == []
    assert mgr.matches("/tmp/.aegis_canary_id_rsa") is None
    for f in armed_status["files"]:
        assert not Path(f["path"]).exists()


def test_rule_engine_canary_open_and_delete(tmp_path: Path) -> None:
    rules_copy = _copy_rules(tmp_path)
    store = RuleStore(rules_path=rules_copy)
    mgr = CanaryManager(base_dir=tmp_path / "canaries")
    store.set_canary_manager(mgr)
    engine = store.clone_for_profile("strict")

    # While disarmed, decoy path does not trigger canary_tripwire
    ev_disarmed = engine.evaluate({
        "pid": 1234,
        "ppid": 1000,
        "comm": "cat",
        "syscall": "openat",
        "target": "/tmp/.aegis_canary_id_rsa",
    })
    assert ev_disarmed["canary_tripped"] is False

    mgr.arm()
    try:
        ev_open = engine.evaluate({
            "pid": 1234,
            "ppid": 1000,
            "comm": "cat",
            "syscall": "openat",
            "target": "/tmp/.aegis_canary_id_rsa",
        })
        assert ev_open["canary_tripped"] is True
        assert ev_open["severity"] == "CRITICAL"
        assert ev_open["risk_score"] == 100
        assert ev_open["rule_matched"] == "canary_tripwire"
        assert "CANARY TRIPPED" in ev_open["reason"]
        assert "T1552" in ev_open["mitre_tag"]

        ev_del = engine.evaluate({
            "pid": 1235,
            "ppid": 1000,
            "comm": "rm",
            "syscall": "unlinkat",
            "target": "/tmp/.aegis_canary_aws_creds",
        })
        assert ev_del["canary_tripped"] is True
        assert ev_del["severity"] == "CRITICAL"
        assert ev_del["risk_score"] == 100
        assert "T1486" in ev_del["mitre_tag"]
    finally:
        mgr.disarm()


def test_canary_api_toggle_and_simulate_with_sigkill(tmp_path: Path) -> None:
    rules_copy = _copy_rules(tmp_path)
    app, _ = create_app(db_path=tmp_path / "phase4_canary.db", mock_mode=True, rules_path=rules_copy)
    client = app.test_client()
    canary_mgr: CanaryManager = app.extensions["xray_canary"]

    try:
        st0 = client.get("/api/canaries").get_json()
        assert st0["armed"] is False

        t_on = client.post("/api/canaries/toggle", json={"armed": True})
        assert t_on.status_code == 200
        assert t_on.get_json()["armed"] is True

        # Enable In-Kernel Kill so canary simulation honors SIGKILL
        assert client.post("/api/kernel/config", json={"in_kernel_kill": True}).status_code == 200

        sim = client.post("/api/canaries/simulate", json={"syscall": "openat"})
        assert sim.status_code == 200
        body = sim.get_json()
        assert body["ok"] is True
        evt = body["event"]
        assert evt["canary_tripped"] is True
        assert evt["severity"] == "CRITICAL"
        assert evt["risk_score"] == 100
        assert evt["in_kernel_killed"] is True
        assert evt["block_method"] == "SIGKILL"
        assert body["canaries"]["trip_count"] >= 1

        t_off = client.post("/api/canaries/toggle", json={"armed": False})
        assert t_off.status_code == 200
        assert t_off.get_json()["armed"] is False
    finally:
        canary_mgr.disarm()


def test_sensor_watchdog_rules_integrity_and_proc_probe(tmp_path: Path) -> None:
    rules_copy = _copy_rules(tmp_path)
    alerts: list[dict] = []
    wd = SensorWatchdog(rules_path=rules_copy, aegis_pid=77777, on_tamper=alerts.append)

    # No change -> no alert
    assert wd.check_rules_integrity() is None

    # Authorized write + refresh_rules_hash -> no alert
    rules_copy.write_text(rules_copy.read_text(encoding="utf-8") + "\n# authorized\n", encoding="utf-8")
    wd.refresh_rules_hash()
    assert wd.check_rules_integrity() is None
    assert len(alerts) == 0

    # External unauthorized modification -> CRITICAL: SENSOR TAMPERING
    time.sleep(0.02)
    with rules_copy.open("a", encoding="utf-8") as fh:
        fh.write("\n# attacker tampering\n")
    os.utime(rules_copy, ns=(time.time_ns() + 1_000_000_000, time.time_ns() + 1_000_000_000))

    alert = wd.check_rules_integrity()
    assert alert is not None
    assert alert["sensor_tamper"] is True
    assert alert["severity"] == "CRITICAL"
    assert alert["risk_score"] == 100
    assert "T1562.001" in alert["mitre_tag"]
    assert "SENSOR TAMPERING" in alert["reason"]
    assert len(alerts) == 1

    # /proc/<aegis_pid> probe detected
    probe = wd.check_event_for_tamper({
        "pid": 8888,
        "comm": "evil_reader",
        "syscall": "openat",
        "target": "/proc/77777/maps",
    })
    assert probe is not None
    assert "T1562.001" in probe["mitre_tag"]

    # Self-inspection by protected PID ignored
    assert wd.check_event_for_tamper({
        "pid": 77777,
        "comm": "aegis",
        "syscall": "openat",
        "target": "/proc/77777/status",
    }) is None

    # Acknowledge clears banner flag while retaining count
    ack = wd.acknowledge()
    assert ack["tamper_detected"] is False
    assert ack["tamper_count"] == 1


def test_watchdog_api_simulate_and_ack(tmp_path: Path) -> None:
    rules_copy = _copy_rules(tmp_path)
    app, _ = create_app(db_path=tmp_path / "phase4_wd.db", mock_mode=True, rules_path=rules_copy)
    client = app.test_client()

    st0 = client.get("/api/watchdog/status").get_json()
    assert st0["active"] is True
    assert st0["tamper_detected"] is False

    sim = client.post("/api/watchdog/simulate-tamper", json={"kind": "rules_yaml"})
    assert sim.status_code == 200
    body = sim.get_json()
    assert body["ok"] is True
    assert body["alert"]["sensor_tamper"] is True
    assert body["alert"]["severity"] == "CRITICAL"
    assert "T1562.001" in body["alert"]["mitre_tag"]
    assert body["watchdog"]["tamper_detected"] is True
    assert body["watchdog"]["tamper_count"] >= 1

    ack = client.post("/api/watchdog/ack")
    assert ack.status_code == 200
    assert ack.get_json()["watchdog"]["tamper_detected"] is False


def test_watchdog_tamper_honors_sigkill_and_autofreeze(tmp_path: Path) -> None:
    rules_copy = _copy_rules(tmp_path)
    app, _ = create_app(db_path=tmp_path / "phase4_wd_contain.db", mock_mode=True, rules_path=rules_copy)
    client = app.test_client()
    controller = app.extensions["xray_controller"]
    wd: SensorWatchdog = app.extensions["xray_watchdog"]

    # Mock Mode exposes clean Linux path instead of local Windows path
    assert wd.display_rules_path == "/etc/aegis/rules.yaml"
    assert client.get("/api/watchdog/status").get_json()["rules_path"] == "/etc/aegis/rules.yaml"

    # openat with write flags targeting rules.yaml is flagged directly
    assert wd.check_event_for_tamper({
        "pid": 5555,
        "comm": "sed",
        "syscall": "openat",
        "target": "/etc/aegis/rules.yaml",
        "details": {"flags": "O_WRONLY|O_TRUNC"},
    }) is not None

    # Auto-Freeze (with in_kernel_kill OFF) freezes offending PID (SIGSTOP)
    sim_freeze = client.post("/api/watchdog/simulate-tamper", json={"kind": "rules_yaml", "auto_freeze": True})
    assert sim_freeze.status_code == 200
    f_alert = sim_freeze.get_json()["alert"]
    assert f_alert["target"] == "/etc/aegis/rules.yaml"
    assert f_alert["blocked_in_kernel"] is True
    assert f_alert["block_method"] == "SIGSTOP"
    assert controller.get_state(int(f_alert["pid"])) == "paused"

    # In-Kernel Kill ON kills offending PID (SIGKILL) and increments in_kernel_kills
    assert client.post("/api/kernel/config", json={"in_kernel_kill": True}).status_code == 200
    sim_kill = client.post("/api/watchdog/simulate-tamper", json={"kind": "rules_yaml"})
    assert sim_kill.status_code == 200
    k_alert = sim_kill.get_json()["alert"]
    assert k_alert["in_kernel_killed"] is True
    assert k_alert["blocked_in_kernel"] is True
    assert k_alert["block_method"] == "SIGKILL"
    assert controller.get_state(int(k_alert["pid"])) == "killed"
    st = client.get("/api/kernel/status").get_json()
    assert st["in_kernel_kills"] >= 1


def test_live_topology_header_has_no_duplicate_containment_buttons() -> None:
    topo_src = (ROOT_DIR / "frontend" / "src" / "components" / "LiveTopology.jsx").read_text(encoding="utf-8")
    assert "onControlProcess" not in topo_src
    assert 'label: "Pause"' not in topo_src
    assert 'label: "Resume"' not in topo_src
    assert 'label: "Kill"' not in topo_src
    assert "Evidence (.zip)" in topo_src
