"""Phase 4.5 tests: Host Health endpoint, Guided Tour steps, and TopHeader integration."""

from __future__ import annotations

from pathlib import Path

from src.host_health import HostHealthMonitor
from src.server import create_app

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_host_health_monitor_mock_bounds() -> None:
    mon = HostHealthMonitor()
    snap = mon.snapshot(mode="mock", active_sessions=2)
    assert snap["mock"] is True
    assert snap["simulated"] is True
    assert snap["distro"] == "Ubuntu"
    assert snap["kernel"] == "6.8"
    assert 0 <= snap["cpu_pct"] <= 100
    assert 0 <= snap["mem_pct"] <= 100
    assert snap["uptime_seconds"] > 0
    assert snap["active_sessions"] == 2
    assert snap["sensor_status"] == "MOCK"
    assert "MOCK" in snap["label"]


def test_api_host_health_mock_mode(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "phase45.db", mock_mode=True)
    client = app.test_client()

    res = client.get("/api/host/health")
    assert res.status_code == 200
    body = res.get_json()
    for key in (
        "distro",
        "kernel",
        "cpu_pct",
        "mem_pct",
        "uptime_seconds",
        "sensor_status",
        "simulated",
        "mock",
        "label",
    ):
        assert key in body, f"Missing key: {key}"
    assert body["simulated"] is True
    assert body["mock"] is True
    assert "MOCK" in body["label"]


def test_guided_tour_and_header_wiring() -> None:
    tour_src = (ROOT_DIR / "frontend" / "src" / "components" / "GuidedTour.jsx").read_text(encoding="utf-8")
    for expected in (
        "Event Stream",
        "Live System Topology",
        "Event Forensics & Containment",
        "Time-Travel Flight Recorder",
        "Kernel Inspector & Defense",
        'e.key === "Escape"',
    ):
        assert expected in tour_src, f"Missing in GuidedTour.jsx: {expected}"

    hdr_src = (ROOT_DIR / "frontend" / "src" / "components" / "TopHeader.jsx").read_text(encoding="utf-8")
    assert "hostHealth" in hdr_src
    assert "onStartTour" in hdr_src
    assert "Tour" in hdr_src
