"""Unit tests for SQLite flight recorder storage and forensic report exports."""

from __future__ import annotations

from pathlib import Path

from src.db import (
    FlightRecorderDB,
    compute_session_diff,
    get_clean_calculator_baseline,
    get_infected_calculator_preset,
)


def test_session_crud_and_events_replay(tmp_path: Path) -> None:
    db = FlightRecorderDB(tmp_path / "test_xray.db")
    session = db.create_session(command="python3 app.py", target_pid=1234, profile="strict", mode="mock", auto_freeze=True)
    sid = session["id"]
    assert session["status"] == "running"
    assert session["auto_freeze"] is True

    db.add_event(
        sid,
        {
            "pid": 1234,
            "ppid": 1000,
            "comm": "python3",
            "category": "file",
            "syscall": "openat",
            "target": "/tmp/hello.txt",
            "severity": "INFO",
            "risk_score": 10,
            "rule_matched": "file_access_benign",
            "reason": "Standard file access",
        },
    )
    db.add_event(
        sid,
        {
            "pid": 1235,
            "ppid": 1234,
            "comm": "sh",
            "category": "process",
            "syscall": "execve",
            "target": "/bin/sh",
            "details": {"args": "-c echo ok"},
            "severity": "WARNING",
            "risk_score": 55,
            "rule_matched": "monitored_binary_exec",
            "reason": "Shell spawned",
        },
    )
    db.add_event(
        sid,
        {
            "pid": 1234,
            "ppid": 1000,
            "comm": "python3",
            "category": "file",
            "syscall": "openat",
            "target": "/home/user/.ssh/id_rsa",
            "severity": "CRITICAL",
            "risk_score": 95,
            "rule_matched": "sensitive_path_critical",
            "reason": "SSH key accessed",
        },
    )

    events = db.get_events(sid)
    assert len(events) == 3
    assert [e["severity"] for e in events] == ["INFO", "WARNING", "CRITICAL"]

    # Category and severity filters
    assert len(db.get_events(sid, category="files")) == 2
    assert len(db.get_events(sid, category="processes")) == 1
    assert len(db.get_events(sid, category="alerts")) == 2
    assert len(db.get_events(sid, severity="CRITICAL")) == 1

    # Summary & risk escalation
    summary = db.get_session_summary(sid)
    assert summary["total_events"] == 3
    assert summary["critical_alerts"] == 1
    assert summary["warnings"] == 1
    assert summary["files_accessed"] == 2
    assert summary["processes_spawned"] == 1
    assert summary["risk_level"] == "MALICIOUS"

    updated_session = db.get_session(sid)
    assert updated_session is not None
    assert updated_session["risk_level"] == "MALICIOUS"

    # Sessions listing
    listed = db.list_sessions()
    assert len(listed) == 1
    assert listed[0]["event_count"] == 3
    assert listed[0]["critical_count"] == 1


def test_export_json_and_html(tmp_path: Path) -> None:
    db = FlightRecorderDB(tmp_path / "export_test.db")
    session = db.create_session(command="demo/fake_calculator.py", profile="ransomware_watch", mode="mock")
    sid = session["id"]
    db.add_event(
        sid,
        {
            "pid": 41020,
            "ppid": 41000,
            "comm": "python3",
            "category": "network",
            "syscall": "tcp_v4_connect",
            "target": "185.220.101.42:4444",
            "details": {"ip": "185.220.101.42", "port": 4444},
            "severity": "CRITICAL",
            "risk_score": 96,
            "rule_matched": "suspicious_outbound_port",
            "reason": "Flagged C2 port",
        },
    )

    bundle = db.export_json(sid)
    assert bundle is not None
    assert bundle["session"]["id"] == sid
    assert bundle["summary"]["network_connections"] == 1
    assert len(bundle["events"]) == 1

    html_doc = db.export_html(sid)
    assert html_doc is not None
    assert "<!DOCTYPE html>" in html_doc
    assert "AEGIS — Autonomous eBPF Guard &amp; Inspection System" in html_doc
    assert "185.220.101.42:4444" in html_doc
    assert "MALICIOUS" in html_doc
    assert "Attack Kill-Chain Summary" in html_doc
    assert "MITRE ATT&amp;CK Technique Matrix" in html_doc
    assert "@media print" in html_doc
    assert "<svg" in html_doc

    assert db.export_json("missing") is None
    assert db.export_html("missing") is None


def test_session_diff_deltas_and_comparison() -> None:
    clean = get_clean_calculator_baseline()
    infected = get_infected_calculator_preset()
    diff = compute_session_diff(clean, infected)

    assert diff["deltas"]["hidden_child_processes"] == 2
    assert diff["deltas"]["sensitive_file_reads"] == 3
    assert diff["deltas"]["outbound_sockets"] == 1
    assert diff["deltas"]["file_deletions"] == 1
    assert diff["deltas"]["critical_alerts"] == 5
    assert len(diff["comparison"]["only_in_target"]) >= 5
    assert any(e["target"] == "/home/analyst/.ssh/fake_id_rsa" for e in diff["comparison"]["only_in_target"])
