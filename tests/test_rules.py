"""Unit tests for X-Ray Vision rule engine and YAML policy profiles."""

from __future__ import annotations

import pytest

from src.rules import RuleEngine, compute_risk_from_counts, compute_risk_status


def test_list_profiles_and_switch() -> None:
    engine = RuleEngine(profile="strict")
    profiles = engine.list_profiles()
    assert {"strict", "dev", "ransomware_watch"}.issubset(profiles.keys())

    engine.set_profile("dev")
    assert engine.profile_name == "dev"

    with pytest.raises(ValueError):
        engine.set_profile("nonexistent_profile")


def test_sensitive_file_paths_strict() -> None:
    engine = RuleEngine(profile="strict")
    ssh_evt = engine.evaluate({"syscall": "openat", "target": "/home/user/.ssh/id_rsa"})
    assert ssh_evt["severity"] == "CRITICAL"
    assert ssh_evt["rule_matched"] == "sensitive_path_critical"

    env_evt = engine.evaluate({"syscall": "openat", "target": "/app/.env"})
    assert env_evt["severity"] == "CRITICAL"

    passwd_evt = engine.evaluate({"syscall": "openat", "target": "/etc/passwd"})
    assert passwd_evt["severity"] == "CRITICAL"

    cfg_evt = engine.evaluate({"syscall": "openat", "target": "/home/user/.config/app.ini"})
    assert cfg_evt["severity"] == "WARNING"

    benign_evt = engine.evaluate({"syscall": "openat", "target": "/usr/lib/python3.12/math.py"})
    assert benign_evt["severity"] == "INFO"


def test_network_rules_strict_vs_dev() -> None:
    strict = RuleEngine(profile="strict")
    dev = RuleEngine(profile="dev")

    local_event = {
        "syscall": "tcp_v4_connect",
        "target": "127.0.0.1:8080",
        "details": {"ip": "127.0.0.1", "port": 8080},
    }
    assert strict.evaluate(local_event)["severity"] == "CRITICAL"
    assert dev.evaluate(local_event)["severity"] == "INFO"

    c2_event = {
        "syscall": "tcp_v4_connect",
        "target": "185.220.101.42:4444",
        "details": {"ip": "185.220.101.42", "port": 4444},
    }
    assert strict.evaluate(c2_event)["severity"] == "CRITICAL"
    assert dev.evaluate(c2_event)["severity"] == "CRITICAL"


def test_process_exec_rules() -> None:
    strict = RuleEngine(profile="strict")
    dev = RuleEngine(profile="dev")

    curl_evt = {"syscall": "execve", "target": "/usr/bin/curl", "details": {"args": "http://example.com"}}
    assert strict.evaluate(curl_evt)["severity"] == "CRITICAL"
    assert dev.evaluate(curl_evt)["severity"] == "WARNING"

    sh_evt = {"syscall": "execve", "target": "/bin/sh", "details": {"args": "-c 'echo hi'"}}
    assert strict.evaluate(sh_evt)["severity"] == "WARNING"


def test_deletion_burst_thresholds() -> None:
    base_ts = 1_700_000_000_000

    # Strict: >=3 deletes in 5s triggers CRITICAL
    strict = RuleEngine(profile="strict")
    r1 = strict.evaluate({"syscall": "unlinkat", "target": "/tmp/a", "timestamp_ms": base_ts})
    r2 = strict.evaluate({"syscall": "unlinkat", "target": "/tmp/b", "timestamp_ms": base_ts + 500})
    r3 = strict.evaluate({"syscall": "unlinkat", "target": "/tmp/c", "timestamp_ms": base_ts + 1000})
    assert r1["severity"] == "WARNING"
    assert r2["severity"] == "WARNING"
    assert r3["severity"] == "CRITICAL"
    assert r3["rule_matched"] == "rapid_deletion_burst"

    # Ransomware watch: >=2 deletes in 5s triggers CRITICAL
    rw = RuleEngine(profile="ransomware_watch")
    w1 = rw.evaluate({"syscall": "unlinkat", "target": "/tmp/1", "timestamp_ms": base_ts})
    w2 = rw.evaluate({"syscall": "unlinkat", "target": "/tmp/2", "timestamp_ms": base_ts + 400})
    assert w1["severity"] == "WARNING"
    assert w2["severity"] == "CRITICAL"

    # Window expiry resets burst counter
    w3 = rw.evaluate({"syscall": "unlinkat", "target": "/tmp/3", "timestamp_ms": base_ts + 10_000})
    assert w3["severity"] == "WARNING"


def test_risk_status_mapping() -> None:
    assert compute_risk_from_counts(0, 0) == "SAFE"
    assert compute_risk_from_counts(0, 2) == "SUSPICIOUS"
    assert compute_risk_from_counts(1, 0) == "MALICIOUS"

    assert compute_risk_status([{"severity": "INFO"}]) == "SAFE"
    assert compute_risk_status([{"severity": "INFO"}, {"severity": "WARNING"}]) == "SUSPICIOUS"
    assert compute_risk_status([{"severity": "WARNING"}, {"severity": "CRITICAL"}]) == "MALICIOUS"


def test_mitre_enrichment_and_raw_call() -> None:
    engine = RuleEngine(profile="strict")

    ssh_evt = engine.evaluate({"syscall": "openat", "target": "/home/analyst/.ssh/fake_id_rsa", "details": {"flags": "O_RDONLY"}})
    assert ssh_evt["mitre_tag"] == "T1552.004 Private Keys"
    assert 'openat(AT_FDCWD, "/home/analyst/.ssh/fake_id_rsa", O_RDONLY)' == ssh_evt["raw_call"]
    assert ssh_evt["policy_profile"] == "strict"

    env_evt = engine.evaluate({"syscall": "openat", "target": "/app/.env"})
    assert env_evt["mitre_tag"] == "T1552.001 Credentials In Files"

    passwd_evt = engine.evaluate({"syscall": "openat", "target": "/etc/passwd"})
    assert passwd_evt["mitre_tag"] == "T1003.008 /etc/passwd and /etc/shadow"

    sh_evt = engine.evaluate({"syscall": "execve", "target": "/bin/bash", "details": {"args": "-i"}})
    assert sh_evt["mitre_tag"] == "T1059.004 Unix Shell"
    assert "execve(" in sh_evt["raw_call"]

    curl_evt = engine.evaluate({"syscall": "execve", "target": "/usr/bin/curl", "details": {"args": "http://x"}})
    assert curl_evt["mitre_tag"] == "T1105 Ingress Tool Transfer"

    net_evt = engine.evaluate({"syscall": "tcp_v4_connect", "target": "198.51.100.66:4444", "details": {"ip": "198.51.100.66", "port": 4444}})
    assert net_evt["mitre_tag"] == "T1071 Application Layer Protocol"
    assert "htons(4444)" in net_evt["raw_call"]


def test_live_toggle_and_custom_rule() -> None:
    engine = RuleEngine(profile="strict")

    # Disable critical sensitive path rule in strict profile
    toggled = engine.toggle_rule("strict:sensitive_path_critical", enabled=False)
    assert toggled["enabled"] is False
    evt_disabled = engine.evaluate({"syscall": "openat", "target": "/home/user/.ssh/id_rsa"})
    assert evt_disabled["severity"] == "INFO"

    # Re-enable
    engine.toggle_rule("strict:sensitive_path_critical", enabled=True)
    evt_enabled = engine.evaluate({"syscall": "openat", "target": "/home/user/.ssh/id_rsa"})
    assert evt_enabled["severity"] == "CRITICAL"

    # Add custom watch rule
    custom = engine.add_custom_rule(
        pattern="payroll_master.xlsx",
        syscall="openat",
        severity="CRITICAL",
        mitre_tag="T1005 Data from Local System",
        name="Watch Payroll",
        profile="strict",
    )
    assert custom["custom"] is True
    hit = engine.evaluate({"syscall": "openat", "target": "/mnt/share/payroll_master.xlsx"})
    assert hit["severity"] == "CRITICAL"
    assert hit["rule_matched"] == custom["id"]
    assert hit["mitre_tag"] == "T1005 Data from Local System"

