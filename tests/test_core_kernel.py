"""Phase 2 tests: CO-RE agent files, JSON parsing, evasion rules, /api/kernel/config, Scenarios D & E."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

from src.collector import (
    EVENT_EXECVEAT,
    EVENT_IO_URING_SUBMIT,
    EVENT_LSM_FILE_OPEN,
    EVENT_MEMFD_CREATE,
    EVENT_OPENAT,
    EVENT_TCP_CONNECT,
    parse_core_agent_line,
)
from src.rules import RuleEngine
from src.server import create_app

ROOT_DIR = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT_DIR / "src" / "kernel" / "core"


def test_core_c_agent_structure_and_makefile() -> None:
    common_h = (CORE_DIR / "aegis_common.h").read_text(encoding="utf-8")
    bpf_c = (CORE_DIR / "aegis.bpf.c").read_text(encoding="utf-8")
    agent_c = (CORE_DIR / "aegis_agent.c").read_text(encoding="utf-8")
    makefile = (CORE_DIR / "Makefile").read_text(encoding="utf-8")

    # Shared struct contract
    assert "blocked_in_kernel" in common_h
    assert "struct aegis_kernel_stats" in common_h
    assert "#ifndef __VMLINUX_H__" in common_h

    # CO-RE ring buffer, filtering maps, per-CPU stats, blocking, LSM, and evasion hooks
    assert '#include "vmlinux.h"' in bpf_c
    assert "BPF_MAP_TYPE_RINGBUF" in bpf_c
    assert "ignored_pids" in bpf_c
    assert "filter_config" in bpf_c
    assert "kernel_stats" in bpf_c
    assert "BPF_MAP_TYPE_PERCPU_ARRAY" in bpf_c
    assert "bpf_send_signal(SIGSTOP)" in bpf_c
    assert 'SEC("lsm/file_open")' in bpf_c
    assert "sys_enter_memfd_create" in bpf_c
    assert "sys_enter_execveat" in bpf_c
    assert "io_uring_submit_req" in bpf_c

    # Userspace loader checks LSM=bpf, disables autoload by default, reads stdin commands
    assert "bpf_program__set_autoload(skel->progs.aegis_lsm_file_open, false)" in agent_c
    assert "/sys/kernel/security/lsm" in agent_c
    assert "ring_buffer__poll" in agent_c
    assert "set_filtering" in agent_c
    assert "set_in_kernel_block" in agent_c
    assert "ignore_pid" in agent_c

    # Makefile targets
    for target in ("vmlinux:", "bpf:", "skel:", "aegis-agent:"):
        assert target in makefile
    assert "BPFTOOL" in makefile and "btf dump" in makefile
    assert "-lbpf -lelf -lz" in makefile


def test_parse_core_agent_json_lines() -> None:
    assert parse_core_agent_line("") is None
    assert parse_core_agent_line("not json") is None
    assert parse_core_agent_line('{"type":"unknown"}') is None

    stats = parse_core_agent_line(json.dumps({
        "type": "kernel_stats",
        "events_emitted": 42,
        "events_filtered": 150,
        "ringbuf_drops": 0,
        "in_kernel_blocks": 3,
        "filtering_enabled": True,
        "in_kernel_blocking": True,
        "lsm_active": False,
    }))
    assert stats is not None
    assert stats["type"] == "kernel_stats"
    assert stats["events_filtered"] == 150
    assert stats["in_kernel_blocks"] == 3

    memfd = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 2001,
        "ppid": 2000,
        "uid": 1000,
        "event_type": EVENT_MEMFD_CREATE,
        "syscall": "memfd_create",
        "comm": "python3",
        "target": "aegis_memfd_test",
        "args": "T1620",
        "flags": 1,
        "blocked_in_kernel": True,
        "block_method": "SIGSTOP",
    }))
    assert memfd is not None
    assert memfd["event"]["category"] == "evasion"
    assert memfd["event"]["evasion"] is True
    assert memfd["event"]["blocked_in_kernel"] is True
    assert memfd["event"]["block_method"] == "SIGSTOP"

    ex = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 2002,
        "event_type": EVENT_EXECVEAT,
        "syscall": "execveat",
        "comm": "stage",
        "target": "/proc/self/fd/5",
        "flags": 4096,
    }))
    assert ex is not None and ex["event"]["syscall"] == "execveat"

    iu = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 2003,
        "event_type": EVENT_IO_URING_SUBMIT,
        "syscall": "io_uring_submit_req",
        "comm": "python3",
        "target": "io_uring:sqe_submit",
        "flags": 18,
    }))
    assert iu is not None and iu["event"]["category"] == "evasion"

    net = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 2004,
        "event_type": EVENT_TCP_CONNECT,
        "syscall": "tcp_v4_connect",
        "comm": "curl",
        "ip": "198.51.100.10",
        "port": 4444,
    }))
    assert net is not None and net["event"]["target"] == "198.51.100.10:4444"

    lsm = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 2005,
        "event_type": EVENT_LSM_FILE_OPEN,
        "syscall": "openat",
        "comm": "cat",
        "target": "/app/.env",
        "blocked_in_kernel": True,
        "block_method": "LSM_EPERM",
    }))
    assert lsm is not None and lsm["event"]["block_method"] == "LSM_EPERM"
    assert lsm["event"]["details"]["lsm_denied"] is True

    op = parse_core_agent_line(json.dumps({
        "type": "event",
        "pid": 2006,
        "event_type": EVENT_OPENAT,
        "syscall": "openat",
        "comm": "python3",
        "target": "/etc/passwd",
        "flags": 0,
    }))
    assert op is not None and op["event"]["category"] == "file"


def test_evasion_rules_and_stateful_chains() -> None:
    strict = RuleEngine(profile="strict")
    t0 = 1_700_000_000_000

    e1 = strict.evaluate({
        "pid": 900,
        "ppid": 890,
        "comm": "python3",
        "syscall": "memfd_create",
        "target": "aegis_memfd_test",
        "timestamp_ms": t0,
    })
    assert e1["severity"] == "CRITICAL"
    assert e1["evasion"] is True
    assert "T1620" in e1["mitre_tag"]

    e2 = strict.evaluate({
        "pid": 901,
        "ppid": 900,
        "comm": "memfd:stage",
        "syscall": "execveat",
        "target": "/proc/self/fd/5",
        "timestamp_ms": t0 + 400,
    })
    assert e2["severity"] == "CRITICAL"
    assert e2["rule_type"] == "stateful"
    assert e2["rule_matched"] == "stateful_fileless_ram_execution"

    # io_uring under strict -> CRITICAL, under dev -> WARNING (single rule)
    strict.reset_state()
    iu_strict = strict.evaluate({
        "pid": 910,
        "ppid": 900,
        "comm": "python3",
        "syscall": "io_uring_submit_req",
        "target": "IORING_OP_OPENAT:/app/.env",
        "timestamp_ms": t0,
    })
    assert iu_strict["severity"] == "CRITICAL"
    assert iu_strict["evasion"] is True
    assert "T1562" in iu_strict["mitre_tag"]

    dev = RuleEngine(profile="dev")
    iu_dev = dev.evaluate({
        "pid": 911,
        "ppid": 900,
        "comm": "python3",
        "syscall": "io_uring_submit_req",
        "target": "IORING_OP_NOP",
        "timestamp_ms": t0,
    })
    assert iu_dev["severity"] == "WARNING"


def test_kernel_config_and_evasion_scenarios_mock_mode(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "phase2.db", mock_mode=True, step_delay=0.005)
    client = app.test_client()

    # Initial status exposes CO-RE fields
    st0 = client.get("/api/kernel/status").get_json()
    assert st0["engine"] == "mock"
    assert st0["lsm_active"] is False
    assert st0["filtering_enabled"] is True
    assert st0["in_kernel_blocking"] is False
    assert st0["events_filtered"] == 0
    assert st0["in_kernel_blocks"] == 0
    assert "RINGBUF" in st0["ring_buffer"]["type"]

    # Invalid kernel config returns 400
    assert client.post("/api/kernel/config", json={}).status_code == 400
    assert client.post("/api/kernel/config", json={"ignore_pid": -1}).status_code == 400

    # Enable in-kernel blocking live
    cfg = client.post("/api/kernel/config", json={"filtering_enabled": True, "in_kernel_blocking": True})
    assert cfg.status_code == 200
    assert cfg.get_json()["in_kernel_blocking"] is True

    # Run Scenario D: Fileless Malware
    d_sid = client.post("/api/session/start", json={"scenario": "fileless_malware", "profile": "strict", "step_delay": 0.005}).get_json()["session"]["id"]
    deadline = time.time() + 5.0
    d_data = {}
    while time.time() < deadline:
        d_data = client.get(f"/api/sessions/{d_sid}/events").get_json()
        if d_data["session"]["status"] != "running":
            break
        time.sleep(0.04)

    assert len(d_data["events"]) == 10
    assert any(e["syscall"] == "memfd_create" and e["evasion"] is True for e in d_data["events"])
    assert any(e["syscall"] == "execveat" and e["blocked_in_kernel"] is True for e in d_data["events"])

    # Run Scenario E: io_uring Stealth Exfiltration
    e_sid = client.post("/api/session/start", json={"scenario": "iouring_stealth", "profile": "strict", "step_delay": 0.005}).get_json()["session"]["id"]
    deadline = time.time() + 5.0
    e_data = {}
    while time.time() < deadline:
        e_data = client.get(f"/api/sessions/{e_sid}/events").get_json()
        if e_data["session"]["status"] != "running":
            break
        time.sleep(0.04)

    assert len(e_data["events"]) == 10
    assert any(e["syscall"] == "io_uring_submit_req" and e["evasion"] is True for e in e_data["events"])
    assert any(e["blocked_in_kernel"] is True for e in e_data["events"])

    st1 = client.get("/api/kernel/status").get_json()
    assert st1["events_filtered"] > 0
    assert st1["in_kernel_blocks"] > 0


def test_evasion_demo_scripts_exit_cleanly() -> None:
    for script in ("demo/fileless_sim.py", "demo/iouring_sim.py"):
        res = subprocess.run(
            [sys.executable, str(ROOT_DIR / script), "--non-interactive"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert res.returncode == 0, f"{script} failed: {res.stderr}"
