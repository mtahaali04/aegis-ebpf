"""Non-blocking Discord/Slack webhook dispatcher with rate-limiting & .env loading."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

DEFAULT_DASHBOARD_URL = "http://127.0.0.1:5050"


def _normalize_dashboard_url(raw: str | None) -> str:
    clean = str(raw or "").strip().rstrip("/")
    return clean if clean else DEFAULT_DASHBOARD_URL


def load_dotenv_file(env_path: str | Path | None = None) -> None:
    """Populate missing environment variables from a local .env file (stdlib-only)."""
    candidate = Path(env_path) if env_path else (Path(__file__).resolve().parent.parent / ".env")
    if not candidate.is_file():
        return
    try:
        for raw_line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


def detect_provider(url: str) -> str:
    """Detect webhook provider from URL hostname."""
    host = (urlparse(url or "").hostname or "").lower()
    if "discord" in host or "discordapp" in host:
        return "discord"
    if "slack" in host:
        return "slack"
    return "generic"


def mask_webhook_url(url: str) -> str:
    """Redact the secret token segment of a webhook URL for safe UI display."""
    clean = (url or "").strip()
    if not clean:
        return ""
    parsed = urlparse(clean)
    if not parsed.scheme or not parsed.netloc:
        return "***"
    parts = parsed.path.split("/")
    if len(parts) > 2 and parts[-1]:
        parts[-1] = "••••" + parts[-1][-4:] if len(parts[-1]) > 4 else "••••"
    return f"{parsed.scheme}://{parsed.netloc}{'/'.join(parts)}"


class WebhookDispatcher:
    """Thread-safe, rate-limited, non-blocking webhook alert dispatcher."""

    def __init__(
        self,
        url: str | None = None,
        enabled: bool | None = None,
        dashboard_url: str | None = None,
        cooldown_seconds: float = 5.0,
        timeout: float = 5.0,
        load_env: bool = True,
    ) -> None:
        if load_env:
            load_dotenv_file()
        self._lock = threading.RLock()
        env_url = os.environ.get("AEGIS_WEBHOOK_URL", "").strip()
        self._url = (url if url is not None else env_url).strip()
        env_dash = os.environ.get("AEGIS_DASHBOARD_URL", "").strip()
        self._dashboard_url = _normalize_dashboard_url(dashboard_url if dashboard_url is not None else env_dash)
        if enabled is not None:
            self._enabled = bool(enabled)
        else:
            env_flag = os.environ.get("AEGIS_WEBHOOK_ENABLED", "").strip().lower()
            if env_flag in ("0", "false", "no", "off"):
                self._enabled = False
            elif env_flag in ("1", "true", "yes", "on"):
                self._enabled = True
            else:
                self._enabled = bool(self._url)

        self._cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._timeout = max(1.0, float(timeout))
        self._last_sent: dict[tuple[str, int], float] = {}
        self._stats = {"sent": 0, "rate_limited": 0, "failed": 0}

    def configure(
        self,
        url: str | None = None,
        enabled: bool | None = None,
        dashboard_url: str | None = None,
        cooldown_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Update webhook configuration at runtime without restarting the server."""
        with self._lock:
            if url is not None:
                cleaned = str(url).strip()
                # Ignore masked placeholder echoes from the UI.
                if "••••" not in cleaned:
                    self._url = cleaned
            if enabled is not None:
                self._enabled = bool(enabled)
            if dashboard_url is not None:
                self._dashboard_url = _normalize_dashboard_url(dashboard_url)
            if cooldown_seconds is not None:
                self._cooldown_seconds = max(0.0, float(cooldown_seconds))
            return self.get_status()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "configured": bool(self._url),
                "enabled": self._enabled,
                "provider": detect_provider(self._url) if self._url else "none",
                "masked_url": mask_webhook_url(self._url),
                "dashboard_url": self._dashboard_url,
                "cooldown_seconds": self._cooldown_seconds,
                "stats": dict(self._stats),
            }

    def build_payload(
        self,
        event: dict[str, Any],
        containment: str = "MONITORED",
        provider: str | None = None,
        is_test: bool = False,
    ) -> dict[str, Any]:
        """Build a formatted Discord embed, Slack Block Kit payload, or generic JSON."""
        prov = provider or detect_provider(self._url)
        sev = str(event.get("severity", "CRITICAL")).upper()
        pid = int(event.get("pid", 0))
        comm = str(event.get("comm", "unknown"))
        syscall = str(event.get("syscall", "unknown"))
        target = str(event.get("target", "—"))
        mitre = str(event.get("mitre_tag") or "—")
        rule = str(event.get("rule_matched") or "—")
        reason = str(event.get("reason") or "Critical policy violation detected.")
        rule_type = str(event.get("rule_type") or "single").upper()
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

        title_prefix = "[TEST] " if is_test else ""
        title = f"{title_prefix}AEGIS {sev} Alert — {rule}"
        if rule_type == "STATEFUL":
            title = f"{title_prefix}AEGIS STATEFUL CHAIN ({sev}) — {rule}"

        color_int = 0xEF4444 if sev == "CRITICAL" else (0xF59E0B if sev == "WARNING" else 0x10B981)
        color_hex = "#EF4444" if sev == "CRITICAL" else ("#F59E0B" if sev == "WARNING" else "#10B981")

        with self._lock:
            base_url = self._dashboard_url
        session_id = str(event.get("session_id") or "").strip()
        event_id = event.get("id") if event.get("id") is not None else event.get("event_id")

        if session_id:
            s_q = quote(session_id, safe="")
            embed_url = f"{base_url}/?session={s_q}&pid={pid}"
            inspect_url = f"{base_url}/?session={s_q}&event={quote(str(event_id), safe='')}" if event_id is not None else embed_url
            triage_url = f"{base_url}/?session={s_q}&pid={pid}&triage=1"
            quick_actions = f"[Inspect Threat]({inspect_url}) • [Run AI Triage]({triage_url})"
        else:
            embed_url = base_url
            quick_actions = f"[Open Dashboard]({base_url}) • [Inspect Threat]({base_url}/?pid={pid}) • [Run AI Triage]({base_url}/?pid={pid}&triage=1)"

        if prov == "discord":
            return {
                "username": "AEGIS eBPF Guard",
                "embeds": [
                    {
                        "title": title[:250],
                        "url": embed_url,
                        "description": reason[:1024],
                        "color": color_int,
                        "fields": [
                            {"name": "Severity", "value": sev, "inline": True},
                            {"name": "PID / Comm", "value": f"`{pid} ({comm})`", "inline": True},
                            {"name": "Containment", "value": f"**{containment}**", "inline": True},
                            {"name": "Syscall", "value": f"`{syscall}`", "inline": True},
                            {"name": "MITRE ATT&CK", "value": mitre, "inline": True},
                            {"name": "Rule Type", "value": rule_type, "inline": True},
                            {"name": "Target", "value": f"`{target[:300]}`", "inline": False},
                            {"name": "Quick Actions", "value": quick_actions, "inline": False},
                        ],
                        "footer": {"text": "AEGIS Autonomous eBPF Guard & Inspection System"},
                        "timestamp": ts,
                    }
                ],
            }

        if prov == "slack":
            slack_actions = (
                f"<{inspect_url}|Inspect Threat> • <{triage_url}|Run AI Triage>"
                if session_id
                else f"<{base_url}|Open Dashboard>"
            )
            return {
                "text": f"{title} | PID {pid} ({comm}) | {syscall} -> {target} | {containment}",
                "attachments": [
                    {
                        "color": color_hex,
                        "blocks": [
                            {
                                "type": "header",
                                "text": {"type": "plain_text", "text": title[:150], "emoji": False},
                            },
                            {
                                "type": "section",
                                "text": {"type": "mrkdwn", "text": reason[:2000]},
                            },
                            {
                                "type": "section",
                                "fields": [
                                    {"type": "mrkdwn", "text": f"*Severity:*\n{sev}"},
                                    {"type": "mrkdwn", "text": f"*PID / Comm:*\n`{pid} ({comm})`"},
                                    {"type": "mrkdwn", "text": f"*Syscall & Target:*\n`{syscall}` `{target[:200]}`"},
                                    {"type": "mrkdwn", "text": f"*MITRE ATT&CK:*\n{mitre}"},
                                    {"type": "mrkdwn", "text": f"*Rule:*\n`{rule}` ({rule_type})"},
                                    {"type": "mrkdwn", "text": f"*Containment:*\n*{containment}*"},
                                ],
                            },
                            {
                                "type": "context",
                                "elements": [
                                    {"type": "mrkdwn", "text": f"AEGIS eBPF Telemetry · {ts} · {slack_actions}"},
                                ],
                            },
                        ],
                    }
                ],
            }

        return {
            "source": "AEGIS",
            "title": title,
            "dashboard_url": embed_url,
            "severity": sev,
            "pid": pid,
            "comm": comm,
            "syscall": syscall,
            "target": target,
            "mitre_tag": mitre,
            "rule_matched": rule,
            "rule_type": rule_type,
            "containment": containment,
            "reason": reason,
            "timestamp": ts,
            "is_test": is_test,
        }

    def _should_allow(self, rule_id: str, pid: int, force: bool = False) -> bool:
        now = time.monotonic()
        key = (str(rule_id or "unknown"), int(pid or 0))
        with self._lock:
            if not force and self._cooldown_seconds > 0:
                last = self._last_sent.get(key)
                if last is not None and (now - last) < self._cooldown_seconds:
                    self._stats["rate_limited"] += 1
                    return False
            self._last_sent[key] = now
            return True

    def _post_json(self, url: str, payload: dict[str, Any]) -> tuple[bool, int, str]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "AEGIS-eBPF-Guard/3.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                code = int(getattr(resp, "status", 200))
                return (200 <= code < 300), code, f"Delivered (HTTP {code})"
        except urllib.error.HTTPError as exc:
            return False, int(exc.code), f"Webhook returned HTTP {exc.code}"
        except Exception as exc:
            return False, 0, f"Delivery failed: {exc}"

    def dispatch_async(
        self,
        event: dict[str, Any],
        containment: str = "MONITORED",
        force: bool = False,
    ) -> bool:
        """Queue a non-blocking webhook alert if enabled, configured, and not rate-limited."""
        with self._lock:
            url = self._url
            enabled = self._enabled
        if not enabled or not url:
            return False

        rule_id = str(event.get("rule_matched") or "critical_alert")
        pid = int(event.get("pid", 0))
        if not self._should_allow(rule_id, pid, force=force):
            return False

        payload = self.build_payload(event, containment=containment, provider=detect_provider(url))

        def _worker() -> None:
            ok, _code, _msg = self._post_json(url, payload)
            with self._lock:
                self._stats["sent" if ok else "failed"] += 1

        threading.Thread(target=_worker, name="aegis-webhook", daemon=True).start()
        return True

    def send_test_alert(
        self,
        session_id: str | None = None,
        event_id: int | None = None,
        pid: int | None = None,
    ) -> dict[str, Any]:
        """Send a synchronous sample alert to verify webhook connectivity safely."""
        with self._lock:
            url = self._url
        if not url:
            return {
                "ok": False,
                "status": 0,
                "provider": "none",
                "message": "No webhook URL configured. Enter a Discord or Slack webhook URL first.",
            }
        provider = detect_provider(url)
        sample: dict[str, Any] = {
            "severity": "CRITICAL",
            "pid": int(pid or 41020),
            "comm": "python3",
            "syscall": "openat",
            "target": "/home/analyst/.ssh/fake_id_rsa",
            "mitre_tag": "T1552.004 Private Keys",
            "rule_matched": "aegis_webhook_test",
            "rule_type": "single",
            "reason": "Sample test alert from AEGIS Policy & Rule Studio.",
        }
        if session_id:
            sample["session_id"] = str(session_id)
        if event_id is not None:
            sample["id"] = int(event_id)
        payload = self.build_payload(sample, containment="TEST ALERT", provider=provider, is_test=True)
        ok, code, message = self._post_json(url, payload)
        with self._lock:
            self._stats["sent" if ok else "failed"] += 1
        return {"ok": ok, "status": code, "provider": provider, "message": message}
