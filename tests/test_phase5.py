"""Phase 5 tests: Executive Overview Command Center contracts and hygiene."""

from __future__ import annotations

import re
from pathlib import Path

from src.server import create_app

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_overview_is_first_and_default_tab() -> None:
    rail_src = (ROOT_DIR / "frontend" / "src" / "components" / "NavRail.jsx").read_text(encoding="utf-8")
    ov_idx = rail_src.index('id: "overview"')
    mon_idx = rail_src.index('id: "monitor"')
    assert ov_idx < mon_idx, "Overview tab must appear before Monitor in NavRail"

    hook_src = (ROOT_DIR / "frontend" / "src" / "hooks" / "useAegisTelemetry.js").read_text(encoding="utf-8")
    assert 'useState("overview")' in hook_src, "Overview must be the default landing tab"


def test_overview_bento_sections_and_hygiene() -> None:
    src = (ROOT_DIR / "frontend" / "src" / "components" / "OverviewTab.jsx").read_text(encoding="utf-8")
    for required in (
        "Host Telemetry",
        "Protection Status",
        "Findings",
        "Just Happened",
        "Session Forensics",
        "System Nominal",
        "Active Threat Detected",
        "In-Kernel SIGKILL",
        "Canary Tripwires",
        "Anti-Tamper Watchdog",
        "Trace Blast Radius",
        "Time-Travel Replay",
        "Evidence Bundle (.zip)",
        "scaleX",
        "watchdogStatus?.alerts",
        "canaryStatus?.last_trip",
        'id="aegis-ov-sigkill"',
        'id="aegis-ov-canary"',
        "htmlFor=",
    ):
        assert required in src, f"Missing required element in OverviewTab.jsx: {required}"

    assert "max-w-[1600px]" not in src
    assert "aegis-overview-scenario" not in src
    assert "transition-all" not in src
    assert "Sparkles" not in src
    assert "hover:brightness" not in src

    analytics_src = (ROOT_DIR / "frontend" / "src" / "components" / "AnalyticsTab.jsx").read_text(encoding="utf-8")
    assert "Baseline Profile Generator" not in analytics_src

    rules_src = (ROOT_DIR / "frontend" / "src" / "components" / "RulesTab.jsx").read_text(encoding="utf-8")
    assert "Generate Baseline Profile" in rules_src


def test_per_edge_blocking_and_unique_contained_pid_counter() -> None:
    topo_src = (ROOT_DIR / "frontend" / "src" / "components" / "LiveTopology.jsx").read_text(encoding="utf-8")
    assert "if (!ed.enforcedKill && !ed.enforcedBlock) return;" in topo_src
    assert "enforcedKill: Boolean(r.enforcedKill)" in topo_src
    assert "isThreatRes" in topo_src

    ov_src = (ROOT_DIR / "frontend" / "src" / "components" / "OverviewTab.jsx").read_text(encoding="utf-8")
    assert "containedPids = new Set()" in ov_src
    assert "blockedOrKilled: containedPids.size" in ov_src
    assert "kernelStatus?.in_kernel_blocks" not in ov_src


def test_index_html_cache_headers_and_asset_cacheability(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "phase5_cache.db", mock_mode=True)
    client = app.test_client()

    idx = client.get("/")
    assert idx.status_code == 200
    assert idx.headers.get("Cache-Control") == "no-cache, no-store, must-revalidate"
    assert idx.headers.get("Pragma") == "no-cache"
    assert idx.headers.get("Expires") == "0"

    fallback = client.get("/deep/client/route")
    assert fallback.status_code == 200
    assert fallback.headers.get("Cache-Control") == "no-cache, no-store, must-revalidate"

    html_text = idx.data.decode("utf-8")
    js_matches = re.findall(r'src="(/assets/[^"]+\.js)"', html_text)
    assert js_matches
    asset_resp = client.get(js_matches[0])
    assert asset_resp.status_code == 200
    assert "no-store" not in str(asset_resp.headers.get("Cache-Control", "")).lower()


def test_ransomware_burst_sigkill_stops_early_and_caps_blocked_pids(tmp_path: Path) -> None:
    import time

    app, _ = create_app(db_path=tmp_path / "phase5_ransom.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    assert client.post("/api/kernel/config", json={"in_kernel_kill": True}).status_code == 200
    resp = client.post(
        "/api/session/start",
        json={"scenario": "ransomware_burst", "profile": "ransomware_watch", "step_delay": 0.005},
    )
    assert resp.status_code == 201
    sid = resp.get_json()["session"]["id"]

    deadline = time.time() + 5.0
    data = {}
    while time.time() < deadline:
        data = client.get(f"/api/sessions/{sid}/events").get_json()
        if data["session"]["status"] != "running":
            break
        time.sleep(0.03)

    events = data["events"]
    assert data["session"]["status"] == "killed"
    assert len(events) <= 10, f"Expected ransomware burst to halt early, got {len(events)} events"
    assert not any("doc_22.pdf" in e.get("target", "") for e in events)
    assert any(e.get("in_kernel_killed") is True and e.get("block_method") == "SIGKILL" for e in events)

    tracked_pids = {int(e["pid"]) for e in events if int(e.get("pid", 0)) > 0}
    killed_pids = {int(e["pid"]) for e in events if e.get("in_kernel_killed")}
    assert len(killed_pids) == 1
    assert len(killed_pids) <= len(tracked_pids)

    kern = client.get("/api/kernel/status").get_json()
    assert kern["in_kernel_kills"] >= 1


def test_os_chip_parity_chain_dedup_and_gitignore() -> None:
    kernel_src = (ROOT_DIR / "frontend" / "src" / "components" / "KernelTab.jsx").read_text(encoding="utf-8")
    assert "hostHealth" in kernel_src
    assert "Simulated on" in kernel_src

    ov_src = (ROOT_DIR / "frontend" / "src" / "components" / "OverviewTab.jsx").read_text(encoding="utf-8")
    assert "criticalChainCount" in ov_src
    assert "ransomware:${pid}" in ov_src

    gi_src = (ROOT_DIR / ".gitignore").read_text(encoding="utf-8")
    assert "docs/recordings/" in gi_src

