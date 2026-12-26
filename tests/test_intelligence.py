"""Phase 1 Intelligence & Automation tests: stateful rules, baselines, webhooks & triage."""

from __future__ import annotations

import shutil
import time
from pathlib import Path

from src.alerts import WebhookDispatcher
from src.db import FlightRecorderDB
from src.rules import DEFAULT_RULES_PATH, RuleEngine, generate_baseline_profile
from src.server import create_app


def _tmp_rules(tmp_path: Path) -> Path:
    dst = tmp_path / "rules.yaml"
    shutil.copy(DEFAULT_RULES_PATH, dst)
    return dst


def test_stateful_credential_exfiltration_and_expiry(tmp_path: Path) -> None:
    engine = RuleEngine(rules_path=_tmp_rules(tmp_path), profile="strict")
    t0 = 1_700_000_000_000

    # Step 1: sensitive file read
    e1 = engine.evaluate({"pid": 500, "ppid": 490, "comm": "python3", "syscall": "openat", "target": "/app/.env", "timestamp_ms": t0})
    assert e1["rule_type"] == "single"

    # Loopback socket must NOT trigger external exfiltration chain
    e_local = engine.evaluate({"pid": 500, "ppid": 490, "comm": "python3", "syscall": "tcp_v4_connect", "target": "127.0.0.1:9999", "timestamp_ms": t0 + 1000})
    assert e_local["rule_matched"] != "stateful_credential_exfiltration"

    # Step 2 (child PID in same tree within 12s): external socket triggers chain
    e2 = engine.evaluate({"pid": 501, "ppid": 500, "comm": "curl", "syscall": "tcp_v4_connect", "target": "185.220.101.42:4444", "timestamp_ms": t0 + 2500})
    assert e2["severity"] == "CRITICAL"
    assert e2["rule_type"] == "stateful"
    assert e2["rule_matched"] == "stateful_credential_exfiltration"
    assert len(e2["matched_steps"]) == 2

    # Outside window should NOT trigger stateful chain
    engine.reset_state()
    engine.evaluate({"pid": 600, "ppid": 590, "comm": "python3", "syscall": "openat", "target": "/app/.env", "timestamp_ms": t0})
    e_late = engine.evaluate({"pid": 600, "ppid": 590, "comm": "curl", "syscall": "tcp_v4_connect", "target": "185.220.101.42:4444", "timestamp_ms": t0 + 25_000})
    assert e_late["rule_type"] == "single"


def test_stateful_ransomware_and_reverse_shell_and_db_persistence(tmp_path: Path) -> None:
    engine = RuleEngine(rules_path=_tmp_rules(tmp_path), profile="dev")
    t0 = 1_700_000_000_000

    # Under dev profile (single-rule burst max_deletes=8), 3 deletes trigger stateful_ransomware_staging_wipe
    for i in range(2):
        res = engine.evaluate({"pid": 700, "ppid": 690, "comm": "python3", "syscall": "unlinkat", "target": f"/tmp/f{i}.txt", "timestamp_ms": t0 + i * 300})
        assert res["rule_type"] == "single"
    r3 = engine.evaluate({"pid": 700, "ppid": 690, "comm": "python3", "syscall": "unlinkat", "target": "/tmp/f2.txt", "timestamp_ms": t0 + 600})
    assert r3["severity"] == "CRITICAL"
    assert r3["rule_type"] == "stateful"
    assert r3["rule_matched"] == "stateful_ransomware_staging_wipe"
    assert len(r3["matched_steps"]) == 3

    # Reverse shell chain: bash spawn -> outbound socket
    engine.reset_state()
    engine.evaluate({"pid": 800, "ppid": 790, "comm": "bash", "syscall": "execve", "target": "/bin/bash", "timestamp_ms": t0})
    rs = engine.evaluate({"pid": 801, "ppid": 800, "comm": "nc", "syscall": "tcp_v4_connect", "target": "198.51.100.10:4444", "timestamp_ms": t0 + 800})
    assert rs["rule_type"] == "stateful"
    assert rs["rule_matched"] == "stateful_reverse_shell_chain"
    assert len(rs["matched_steps"]) == 2

    # SQLite persistence preserves rule_type & matched_steps
    db = FlightRecorderDB(tmp_path / "stateful.db")
    sess = db.create_session(command="test")
    db.add_event(sess["id"], rs)
    stored = db.get_events(sess["id"])[0]
    assert stored["rule_type"] == "stateful"
    assert len(stored["matched_steps"]) == 2


def test_baseline_profile_generation_and_deviation_detection(tmp_path: Path) -> None:
    app, _ = create_app(db_path=tmp_path / "bl.db", rules_path=_tmp_rules(tmp_path), mock_mode=True, step_delay=0.01)
    client = app.test_client()

    # Generate baseline from clean reference session
    gen = client.post("/api/sessions/clean-baseline/generate-profile")
    assert gen.status_code == 200
    body = gen.get_json()
    assert body["ok"] is True
    assert "aegis_baseline:" in body["baseline_yaml"]
    assert body["seccomp_json"]["defaultAction"] == "SCMP_ACT_ERRNO"
    assert body["stats"]["paths_count"] >= 2

    # Apply baseline live and verify deviation detection
    apply_resp = client.post("/api/policies/apply-baseline", json={"baseline_yaml": body["baseline_yaml"], "activate": True})
    assert apply_resp.status_code == 200
    pname = apply_resp.get_json()["profile_name"]

    store = app.extensions["xray_rule_store"]
    eng = store.clone_for_profile(pname)
    allowed_evt = eng.evaluate({"syscall": "openat", "target": "/usr/lib/python3.12/math.py"})
    assert allowed_evt["severity"] == "INFO"

    deviant_file = eng.evaluate({"syscall": "openat", "target": "/home/user/unseen_secret.txt"})
    assert deviant_file["severity"] in ("WARNING", "CRITICAL")
    assert "baseline_deviation" in deviant_file["rule_matched"]

    deviant_bin = eng.evaluate({"syscall": "execve", "target": "/usr/bin/wget"})
    assert deviant_bin["severity"] == "CRITICAL"


def test_webhook_payloads_rate_limit_and_unconfigured_test(tmp_path: Path) -> None:
    disp = WebhookDispatcher(url="https://discord.com/api/webhooks/123456/secretToken99", enabled=True, cooldown_seconds=5.0, load_env=False)
    sample = {
        "severity": "CRITICAL",
        "pid": 41020,
        "comm": "python3",
        "syscall": "openat",
        "target": "/app/.env",
        "mitre_tag": "T1552.001 Credentials In Files",
        "rule_matched": "stateful_credential_exfiltration",
        "rule_type": "stateful",
        "reason": "Credential exfiltration chain detected",
    }
    discord_payload = disp.build_payload(sample, containment="PAUSED (SIGSTOP)", provider="discord")
    assert "embeds" in discord_payload
    assert discord_payload["embeds"][0]["color"] == 0xEF4444
    assert any(f["name"] == "Containment" for f in discord_payload["embeds"][0]["fields"])

    slack_payload = disp.build_payload(sample, containment="MONITORED", provider="slack")
    assert "attachments" in slack_payload
    assert slack_payload["attachments"][0]["color"] == "#EF4444"

    # Rate-limiting allows first, blocks duplicate within cooldown
    assert disp._should_allow("rule_a", 42) is True
    assert disp._should_allow("rule_a", 42) is False
    assert disp.get_status()["stats"]["rate_limited"] == 1
    assert "secretToken99" not in disp.get_status()["masked_url"]

    # Unconfigured webhook test endpoint returns gracefully without crashing
    app, _ = create_app(db_path=tmp_path / "wh.db", rules_path=_tmp_rules(tmp_path), mock_mode=True, step_delay=0.01)
    app.extensions["xray_webhook"].configure(url="", enabled=False)
    client = app.test_client()
    t_resp = client.post("/api/settings/webhook/test")
    assert t_resp.status_code == 200
    assert t_resp.get_json()["ok"] is False

    upd = client.post("/api/settings/webhook", json={"url": "https://hooks.slack.com/services/T00/B00/XYZ123", "enabled": True})
    assert upd.status_code == 200
    assert upd.get_json()["webhook"]["provider"] == "slack"


def test_triage_heuristic_fallback_and_apply_yaml(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    app, _ = create_app(db_path=tmp_path / "tri.db", rules_path=_tmp_rules(tmp_path), mock_mode=True, step_delay=0.01)
    client = app.test_client()

    # Run Scenario A so we have real stateful/critical events in DB
    sid = client.post("/api/session/start", json={"scenario": "credential_stealer", "profile": "strict", "step_delay": 0.01}).get_json()["session"]["id"]
    deadline = time.time() + 5.0
    events = []
    while time.time() < deadline:
        data = client.get(f"/api/sessions/{sid}/events").get_json()
        events = data["events"]
        if data["session"]["status"] != "running":
            break
        time.sleep(0.05)

    assert any(e.get("rule_type") == "stateful" for e in events)
    target_evt = next(e for e in events if e.get("rule_type") == "stateful")

    tri = client.post("/api/triage", json={"session_id": sid, "event_id": target_evt["id"]})
    assert tri.status_code == 200
    t_data = tri.get_json()
    assert t_data["mode"] == "heuristic"
    assert t_data["summary"]
    assert isinstance(t_data["attack_narrative"], list) and len(t_data["attack_narrative"]) >= 2
    assert 0 <= t_data["risk_score"] <= 100
    assert t_data["recommended_rule_yaml"]

    # Hot-reload recommended YAML rule live
    apply_res = client.post("/api/rules/apply-yaml", json={"rule_yaml": t_data["recommended_rule_yaml"], "persist": False})
    assert apply_res.status_code == 201
    assert apply_res.get_json()["applied_count"] >= 1

    # Sanity check direct helper
    bl = generate_baseline_profile({"id": "s1", "command": "demo"}, events[:2])
    assert bl["seccomp_json"]["defaultAction"] == "SCMP_ACT_ERRNO"


def test_discord_webhook_deep_links_and_env_template() -> None:
    root = Path(__file__).resolve().parent.parent
    assert (root / ".env.example").is_file()
    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    assert any(line.strip() == ".env" for line in gitignore.splitlines())

    disp = WebhookDispatcher(
        url="https://discord.com/api/webhooks/123456/secretToken99",
        enabled=True,
        dashboard_url="http://10.0.0.5:5050///",
        load_env=False,
    )
    assert disp.get_status()["dashboard_url"] == "http://10.0.0.5:5050"

    sample = {
        "id": 77,
        "session_id": "abc123def456",
        "severity": "CRITICAL",
        "pid": 41020,
        "comm": "python3",
        "syscall": "openat",
        "target": "/app/.env",
        "mitre_tag": "T1552.001 Credentials In Files",
        "rule_matched": "sensitive_path_critical",
        "rule_type": "single",
        "reason": "Credential read",
    }
    payload = disp.build_payload(sample, containment="PAUSED (SIGSTOP)", provider="discord")
    embed = payload["embeds"][0]
    assert embed["url"] == "http://10.0.0.5:5050/?session=abc123def456&pid=41020"
    qa_field = next(f for f in embed["fields"] if f["name"] == "Quick Actions")
    assert (
        qa_field["value"]
        == "[Inspect Threat](http://10.0.0.5:5050/?session=abc123def456&event=77) • "
        "[Run AI Triage](http://10.0.0.5:5050/?session=abc123def456&pid=41020&triage=1)"
    )

    # Test alert payload without session_id still links cleanly to dashboard_url
    no_sid = disp.build_payload({"severity": "CRITICAL", "pid": 41020}, provider="discord", is_test=True)
    assert no_sid["embeds"][0]["url"] == "http://10.0.0.5:5050"
    assert "http://10.0.0.5:5050" in next(f for f in no_sid["embeds"][0]["fields"] if f["name"] == "Quick Actions")["value"]


def test_gemini_model_default_override_and_fallback(monkeypatch) -> None:
    import io
    import json
    import urllib.error
    import urllib.request
    from src.triage import DEFAULT_GEMINI_MODEL, FALLBACK_GEMINI_MODEL, TriageAnalyzer

    assert DEFAULT_GEMINI_MODEL == "gemini-3.8-flash"
    assert FALLBACK_GEMINI_MODEL == "gemini-flash-latest"

    calls: list[str] = []

    class _FakeResp:
        def __init__(self, body: str) -> None:
            self._buf = io.BytesIO(body.encode("utf-8"))

        def read(self) -> bytes:
            return self._buf.read()

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def _fake_urlopen(req, timeout=12.0):
        calls.append(req.full_url)
        if "custom-flash-model" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", hdrs=None, fp=None)
        payload = {
            "candidates": [{
                "content": {
                    "parts": [{
                        "text": json.dumps({
                            "summary": "AI detected credential theft.",
                            "attack_narrative": ["Opened .env", "Sent outbound TCP"],
                            "risk_score": 95,
                            "risk_justification": "Sensitive file read + egress.",
                            "recommended_rule_yaml": "custom_rules:\n- name: Block Env\n  pattern: .env\n  syscall: openat\n  severity: CRITICAL\n",
                        })
                    }]
                }
            }]
        }
        return _FakeResp(json.dumps(payload))

    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-key-only")
    monkeypatch.setenv("GEMINI_MODEL", "custom-flash-model")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    analyzer = TriageAnalyzer(load_env=False)
    res = analyzer.analyze(event={"pid": 123, "comm": "python3", "syscall": "openat", "target": "/app/.env"})
    assert res["mode"] == "ai"
    assert res["provider"] == "gemini"
    assert res["model"] == "gemini-flash-latest"
    assert len(calls) == 2
    assert "custom-flash-model" in calls[0]
    assert "gemini-flash-latest" in calls[1]
