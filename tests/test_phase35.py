"""Phase 3.5 tests: In-Kernel SIGKILL, Forensic Evidence Bundle (.zip), and Overhead Benchmark."""

from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile
from pathlib import Path

from src.collector import EVENT_MEMFD_CREATE, parse_core_agent_line
from src.server import create_app

ROOT_DIR = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT_DIR / "src" / "kernel" / "core"


def test_core_c_agent_contains_sigkill_support() -> None:
    common_h = (CORE_DIR / "aegis_common.h").read_text(encoding="utf-8")
    bpf_c = (CORE_DIR / "aegis.bpf.c").read_text(encoding="utf-8")
    agent_c = (CORE_DIR / "aegis_agent.c").read_text(encoding="utf-8")

    assert "AEGIS_BLOCK_SIGKILL" in common_h
    assert "in_kernel_killed" in common_h
    assert "in_kernel_kill" in common_h
    assert "in_kernel_kills" in common_h

    assert "#define SIGKILL 9" in bpf_c
    assert "bpf_send_signal(SIGKILL)" in bpf_c
    assert "cfg->in_kernel_kill" in bpf_c

    assert "--in-kernel-kill" in agent_c
    assert "set_in_kernel_kill" in agent_c
    assert '\\"in_kernel_killed\\"' in agent_c
    assert '\\"in_kernel_kills\\"' in agent_c


def test_parse_core_agent_sigkill_fields() -> None:
    stats = parse_core_agent_line(json.dumps({
        "type": "kernel_stats",
        "events_emitted": 12,
        "events_filtered": 40,
        "ringbuf_drops": 0,
        "in_kernel_blocks": 2,
        "in_kernel_kills": 1,
        "filtering_enabled": True,
        "in_kernel_blocking": False,
        "in_kernel_kill": True,
        "lsm_active": False,
    }))
    assert stats is not None
    assert stats["in_kernel_kills"] == 1
    assert stats["in_kernel_kill"] is True

    evt = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 3333,
        "event_type": EVENT_MEMFD_CREATE,
        "syscall": "memfd_create",
        "comm": "python3",
        "target": "aegis_memfd_test",
        "blocked_in_kernel": True,
        "in_kernel_killed": True,
        "block_method": "SIGKILL",
    }))
    assert evt is not None
    assert evt["event"]["in_kernel_killed"] is True
    assert evt["event"]["blocked_in_kernel"] is True
    assert evt["event"]["block_method"] == "SIGKILL"


def test_in_kernel_kill_mock_mode_scenario_d(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "phase35_kill.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    st0 = client.get("/api/kernel/status").get_json()
    assert st0["in_kernel_kill"] is False
    assert st0["in_kernel_kills"] == 0

    cfg = client.post("/api/kernel/config", json={"in_kernel_kill": True})
    assert cfg.status_code == 200
    assert cfg.get_json()["in_kernel_kill"] is True

    resp = client.post(
        "/api/session/start",
        json={"scenario": "fileless_malware", "profile": "strict", "step_delay": 0.005},
    )
    assert resp.status_code == 201
    sid = resp.get_json()["session"]["id"]

    deadline = time.time() + 5.0
    data = {}
    while time.time() < deadline:
        data = client.get(f"/api/sessions/{sid}/events").get_json()
        if data["session"]["status"] != "running":
            break
        time.sleep(0.04)

    assert data["session"]["status"] == "killed"
    killed_events = [e for e in data["events"] if e.get("in_kernel_killed")]
    assert len(killed_events) >= 1
    hit = killed_events[0]
    assert hit["severity"] == "CRITICAL"
    assert hit["risk_score"] == 100
    assert hit["blocked_in_kernel"] is True
    assert hit["block_method"] == "SIGKILL"

    st1 = client.get("/api/kernel/status").get_json()
    assert st1["in_kernel_kills"] >= 1
    assert st1["in_kernel_blocks"] >= 1


def test_evidence_bundle_zip_and_sha256_manifest(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "phase35_bundle.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    assert client.get("/api/sessions/does-not-exist/bundle").status_code == 404

    sid = client.post(
        "/api/session/start",
        json={"scenario": "credential_stealer", "profile": "strict", "step_delay": 0.005},
    ).get_json()["session"]["id"]

    deadline = time.time() + 5.0
    while time.time() < deadline:
        st = client.get(f"/api/sessions/{sid}/events").get_json()
        if st["session"]["status"] != "running":
            break
        time.sleep(0.04)

    res = client.get(f"/api/sessions/{sid}/bundle")
    assert res.status_code == 200
    assert res.mimetype == "application/zip"

    zf = zipfile.ZipFile(io.BytesIO(res.data))
    names = sorted(zf.namelist())
    assert names == [
        "MANIFEST.sha256",
        "incident_report.html",
        "telemetry.json",
        "triage_and_policy.yaml",
    ]

    manifest_lines = [
        line.strip()
        for line in zf.read("MANIFEST.sha256").decode("utf-8").splitlines()
        if line.strip()
    ]
    assert len(manifest_lines) == 3
    for line in manifest_lines:
        expected_hash, fname = line.split("  ", 1)
        actual_hash = hashlib.sha256(zf.read(fname)).hexdigest()
        assert actual_hash == expected_hash, f"Hash mismatch for {fname}"

    telemetry = json.loads(zf.read("telemetry.json").decode("utf-8"))
    assert telemetry["session"]["id"] == sid
    assert "pcb_snapshots" in telemetry
    assert len(telemetry["pcb_snapshots"]) >= 1
    assert len(telemetry["events"]) > 0

    report_html = zf.read("incident_report.html").decode("utf-8")
    assert "AEGIS" in report_html

    policy_yaml = zf.read("triage_and_policy.yaml").decode("utf-8")
    assert "triage_verdict:" in policy_yaml
    assert "seccomp_profile:" in policy_yaml


def test_benchmark_run_endpoint(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "phase35_bench.db", mock_mode=True)
    client = app.test_client()

    bad = client.post("/api/benchmark/run", json={"iterations": "nope"})
    assert bad.status_code == 400

    res = client.post("/api/benchmark/run", json={"iterations": 25000})
    assert res.status_code == 200
    body = res.get_json()
    assert body["ok"] is True
    assert body["simulated"] is True
    assert body["iterations"] == 25000
    for key in ("baseline", "userspace_filtering", "in_kernel_filtering"):
        assert key in body
        assert body[key]["elapsed_ms"] > 0
        assert body[key]["ops_per_sec"] > 0
    assert body["summary"]["speedup_vs_userspace_x"] > 1.0
