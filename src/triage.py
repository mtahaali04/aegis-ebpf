"""AI forensic triage analyzer with deterministic offline heuristic fallback."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import PurePosixPath
from typing import Any

import yaml

from src.alerts import load_dotenv_file

DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"
FALLBACK_GEMINI_MODEL = "gemini-flash-latest"
FALLBACK_GEMINI_MODELS = (FALLBACK_GEMINI_MODEL, "gemini-flash-lite-latest")


class TriageAnalyzer:
    """Analyzes a flagged event + context using Gemini/OpenAI API or offline heuristics."""

    def __init__(self, timeout: float = 12.0, load_env: bool = True) -> None:
        if load_env:
            load_dotenv_file()
        self.timeout = max(2.0, float(timeout))

    def analyze(
        self,
        event: dict[str, Any],
        surrounding_events: list[dict[str, Any]] | None = None,
        process_tree: list[str] | None = None,
        pcb: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return structured forensic triage JSON (AI when key is available, else heuristic)."""
        gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        openai_key = os.environ.get("OPENAI_API_KEY", "").strip()

        context = {
            "event": event,
            "surrounding_events": (surrounding_events or [])[-12:],
            "process_tree": process_tree or [],
            "pcb": pcb or {},
        }

        fallback_reason = "No GEMINI_API_KEY or OPENAI_API_KEY configured."
        if gemini_key:
            try:
                ai_res, used_model = self._call_gemini(gemini_key, context)
                if ai_res:
                    return {**ai_res, "ok": True, "mode": "ai", "provider": "gemini", "model": used_model}
            except Exception as exc:
                fallback_reason = f"Gemini API unavailable ({exc}); used offline heuristic analyzer."
        elif openai_key:
            try:
                ai_res = self._call_openai(openai_key, context)
                if ai_res:
                    return {**ai_res, "ok": True, "mode": "ai", "provider": "openai"}
            except Exception as exc:
                fallback_reason = f"OpenAI API unavailable ({exc}); used offline heuristic analyzer."

        heuristic = self._heuristic_analyze(event, surrounding_events or [], process_tree or [], pcb or {})
        return {
            **heuristic,
            "ok": True,
            "mode": "heuristic",
            "provider": "aegis-heuristic",
            "fallback_reason": fallback_reason,
        }

    @staticmethod
    def _build_prompt(context: dict[str, Any]) -> str:
        slim = json.dumps(context, default=str)[:8000]
        return (
            "You are a Principal Linux Kernel & eBPF Security Analyst for AEGIS.\n"
            "Analyze the telemetry JSON below and return STRICT JSON with exact keys:\n"
            "- summary: string (2-3 sentence executive root-cause explanation)\n"
            "- attack_narrative: array of strings (3-5 concise chronological steps)\n"
            "- risk_score: integer (0 to 100)\n"
            "- risk_justification: string (1 sentence)\n"
            "- recommended_rule_yaml: string (valid YAML with either custom_rules: [...] or stateful_rules: [...])\n\n"
            f"Telemetry:\n{slim}"
        )

    @staticmethod
    def _extract_json(text: str) -> dict[str, Any] | None:
        cleaned = (text or "").strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE | re.DOTALL).strip()
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            return None
        score = int(max(0, min(100, int(parsed.get("risk_score", 75)))))
        narrative = parsed.get("attack_narrative") or []
        if not isinstance(narrative, list):
            narrative = [str(narrative)]
        return {
            "summary": str(parsed.get("summary") or "Suspicious runtime activity detected."),
            "attack_narrative": [str(step) for step in narrative[:8]],
            "risk_score": score,
            "risk_justification": str(parsed.get("risk_justification") or "Score derived from observed syscall context."),
            "recommended_rule_yaml": str(parsed.get("recommended_rule_yaml") or "").strip(),
        }

    def _call_gemini(self, api_key: str, context: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        preferred = os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
        candidates = [preferred]
        for fb in FALLBACK_GEMINI_MODELS:
            if fb not in candidates:
                candidates.append(fb)

        body = {
            "contents": [{"parts": [{"text": self._build_prompt(context)}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
        }
        encoded = json.dumps(body).encode("utf-8")
        last_exc: Exception | None = None

        for model_name in candidates:
            url = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"{model_name}:generateContent?key={api_key}"
            )
            req = urllib.request.Request(
                url,
                data=encoded,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                return self._extract_json(text), model_name
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code in (400, 404, 429, 500, 502, 503, 504) and model_name != candidates[-1]:
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc
                if model_name != candidates[-1]:
                    continue
                raise

        if last_exc is not None:
            raise last_exc
        return None, candidates[-1]

    def _call_openai(self, api_key: str, context: dict[str, Any]) -> dict[str, Any] | None:
        url = "https://api.openai.com/v1/chat/completions"
        body = {
            "model": "gpt-4o-mini",
            "response_format": {"type": "json_object"},
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": "Respond strictly with valid JSON."},
                {"role": "user", "content": self._build_prompt(context)},
            ],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = data["choices"][0]["message"]["content"]
        return self._extract_json(text)

    def _heuristic_analyze(
        self,
        event: dict[str, Any],
        surrounding_events: list[dict[str, Any]],
        process_tree: list[str],
        pcb: dict[str, Any],
    ) -> dict[str, Any]:
        pid = int(event.get("pid", 0))
        comm = str(event.get("comm") or "unknown")
        syscall = str(event.get("syscall") or "unknown").lower()
        target = str(event.get("target") or "")
        mitre = str(event.get("mitre_tag") or "T1059 Execution")
        severity = str(event.get("severity") or "WARNING").upper()
        rule_type = str(event.get("rule_type") or "single").lower()
        matched_steps = event.get("matched_steps") or []
        base_score = int(event.get("risk_score") or (92 if severity == "CRITICAL" else 58 if severity == "WARNING" else 18))

        chain_text = " -> ".join(process_tree) if process_tree else f"PID {pid} ({comm})"
        mem_info = f"{pcb.get('rss_mb', '—')} MB RSS, {pcb.get('fd_count', '—')} open FDs, state {pcb.get('state_code', 'R')}"

        # Determine focused rule pattern & narrative based on event characteristics.
        target_name = PurePosixPath(target.replace("\\", "/")).name if target else syscall
        if rule_type == "stateful" and matched_steps:
            summary = (
                f"Multi-step attack chain intercepted on {chain_text}. "
                f"AEGIS correlated {len(matched_steps)} sequential syscalls inside a single sliding window "
                f"culminating in `{syscall}({target})` ({mitre}). "
                f"Process footprint at intercept: {mem_info}."
            )
            narrative = [
                f"Step {i + 1}: PID {s.get('pid')} ({s.get('comm')}) executed `{s.get('syscall')}` targeting `{s.get('target')}`."
                for i, s in enumerate(matched_steps)
            ]
            narrative.append(f"Policy engine correlated the full sequence and elevated risk to {max(base_score, 96)}/100 ({mitre}).")
            risk_score = max(base_score, 96)
            justification = f"Stateful multi-step correlation matched {len(matched_steps)} ordered indicators tied to {mitre}."
            rule_yaml = self._build_stateful_rule_yaml(event, target, mitre)
        elif syscall == "unlinkat":
            parent_dir = str(PurePosixPath(target.replace("\\", "/")).parent)
            summary = (
                f"Process `{comm}` (PID {pid}) performed file deletion `{target}` along lineage {chain_text}. "
                f"Rapid `unlinkat` sequences are a primary indicator of ransomware encryption/wipe behavior ({mitre}). "
                f"Snapshot at detection: {mem_info}."
            )
            narrative = [
                f"Lineage `{chain_text}` initialized file operations inside `{parent_dir}`.",
                f"PID {pid} (`{comm}`) invoked `unlinkat` on `{target}`.",
                f"Rule engine classified the activity as {severity} ({mitre}).",
            ]
            risk_score = max(base_score, 92 if severity == "CRITICAL" else 68)
            justification = f"Deletion behavior in `{parent_dir}` aligns with {mitre} impact indicators."
            rule_yaml = self._build_custom_rule_yaml(
                name=f"Block Deletion in {parent_dir}",
                pattern=parent_dir if parent_dir not in ("/", ".") else target_name,
                syscall="unlinkat",
                severity="CRITICAL",
                mitre_tag=mitre,
            )
        elif syscall == "tcp_v4_connect":
            ip_part, _, port_part = target.rpartition(":")
            pat = port_part if port_part in ("4444", "1337", "6667", "9001", "9999") else (ip_part or target)
            summary = (
                f"Process `{comm}` (PID {pid}) initiated an outbound TCPv4 socket to `{target}` from lineage {chain_text}. "
                f"This matches command-and-control or exfiltration egress patterns mapped to {mitre}. "
                f"Process snapshot: {mem_info}."
            )
            narrative = [
                f"Execution originated along `{chain_text}` prior to socket creation.",
                f"Kernel kprobe `tcp_v4_connect` captured outbound egress to `{target}`.",
                f"Correlated policy verdict: {severity} ({risk_score if (risk_score := max(base_score, 88)) else 88}/100, {mitre}).",
            ]
            justification = f"Unapproved outbound IPv4 connection to `{target}` matches {mitre}."
            rule_yaml = self._build_custom_rule_yaml(
                name=f"Block Egress to {pat}",
                pattern=pat,
                syscall="tcp_v4_connect",
                severity="CRITICAL",
                mitre_tag=mitre,
            )
        elif syscall == "execve":
            summary = (
                f"Hidden or high-risk child execution detected: `{comm}` (PID {pid}) launched `{target}` via {chain_text}. "
                f"Spawning shell/transfer utilities often precedes credential access or payload staging ({mitre}). "
                f"Process snapshot: {mem_info}."
            )
            narrative = [
                f"Parent process spawned `{target_name}` inside execution chain `{chain_text}`.",
                f"`sys_enter_execve` recorded binary `{target}`.",
                f"Flagged as {severity} under active runtime policy ({mitre}).",
            ]
            risk_score = max(base_score, 86 if severity == "CRITICAL" else 62)
            justification = f"Unexpected execution of `{target_name}` along runtime lineage raises {mitre} risk."
            rule_yaml = self._build_custom_rule_yaml(
                name=f"Flag Execution of {target_name}",
                pattern=target_name or target,
                syscall="execve",
                severity="CRITICAL" if severity == "CRITICAL" else "WARNING",
                mitre_tag=mitre,
            )
        elif syscall in ("memfd_create", "execveat"):
            summary = (
                f"Fileless in-memory execution attempt detected on `{comm}` (PID {pid}) via `{syscall}({target})` "
                f"along lineage {chain_text}. Adversaries use `memfd_create`/`execveat` to stage and execute payloads "
                f"purely in RAM without writing binaries to disk ({mitre}). Snapshot: {mem_info}."
            )
            narrative = [
                f"Lineage `{chain_text}` allocated or executed an anonymous RAM-backed descriptor.",
                f"CO-RE tracepoint `sys_enter_{syscall}` captured target `{target}`.",
                f"Mapped to MITRE ATT&CK {mitre} at severity {severity}.",
            ]
            risk_score = max(base_score, 95)
            justification = f"Anonymous memory staging/execution via `{syscall}` indicates fileless malware ({mitre})."
            rule_yaml = self._build_custom_rule_yaml(
                name=f"Block Fileless {syscall} ({target_name})",
                pattern=target_name or target or "memfd",
                syscall=syscall,
                severity="CRITICAL",
                mitre_tag=mitre,
            )
        elif syscall == "io_uring_submit_req":
            summary = (
                f"Async `io_uring` syscall-evasion activity detected on `{comm}` (PID {pid}) targeting `{target}` "
                f"along {chain_text}. Attackers submit file/network SQEs through `io_uring` to bypass traditional "
                f"syscall tracepoints ({mitre}). Snapshot: {mem_info}."
            )
            narrative = [
                f"Process `{comm}` (PID {pid}) queued an asynchronous submission queue entry (SQE).",
                f"Kernel tracepoint `io_uring/io_uring_submit_req` captured `{target}`.",
                f"Mapped to MITRE ATT&CK {mitre} at severity {severity}.",
            ]
            risk_score = max(base_score, 93)
            justification = f"Async `io_uring` submission bypasses standard syscall sensors ({mitre})."
            rule_yaml = self._build_custom_rule_yaml(
                name="Alert on io_uring Async Bypass",
                pattern="io_uring",
                syscall="io_uring_submit_req",
                severity="CRITICAL",
                mitre_tag=mitre,
            )
        else:
            pat = target_name or target or ".env"
            summary = (
                f"Sensitive filesystem access observed: `{comm}` (PID {pid}) opened `{target}` along {chain_text}. "
                f"Unauthorized credential, key, or identity file reads commonly precede exfiltration ({mitre}). "
                f"Process snapshot: {mem_info}."
            )
            narrative = [
                f"Process `{comm}` (PID {pid}) traversed sensitive path `{target}`.",
                f"`sys_enter_openat` triggered `{event.get('rule_matched') or 'sensitive_path'}`.",
                f"Mapped to MITRE ATT&CK {mitre} at severity {severity}.",
            ]
            risk_score = max(base_score, 90 if severity == "CRITICAL" else 56)
            justification = f"Direct access to sensitive target `{target}` indicates {mitre}."
            rule_yaml = self._build_custom_rule_yaml(
                name=f"Guard Sensitive Target {pat}",
                pattern=pat,
                syscall="openat",
                severity="CRITICAL",
                mitre_tag=mitre,
            )

        if surrounding_events:
            uniq_sys = sorted({str(e.get("syscall", "")) for e in surrounding_events if e.get("syscall")})
            if uniq_sys:
                narrative.append(f"Context window included {len(surrounding_events)} nearby events across syscalls: {', '.join(uniq_sys)}.")

        return {
            "summary": summary,
            "attack_narrative": narrative,
            "risk_score": min(100, max(0, risk_score)),
            "risk_justification": justification,
            "recommended_rule_yaml": rule_yaml,
        }

    @staticmethod
    def _build_custom_rule_yaml(
        name: str,
        pattern: str,
        syscall: str,
        severity: str,
        mitre_tag: str,
    ) -> str:
        payload = {
            "custom_rules": [
                {
                    "name": name,
                    "pattern": pattern,
                    "syscall": syscall,
                    "severity": severity,
                    "profile": "all",
                    "mitre_tag": mitre_tag,
                }
            ]
        }
        return yaml.safe_dump(payload, sort_keys=False).strip()

    @staticmethod
    def _build_stateful_rule_yaml(event: dict[str, Any], target: str, mitre: str) -> str:
        steps = event.get("matched_steps") or []
        rule_name = f"Guard Chain: {event.get('comm') or 'proc'} {PurePosixPath(target.replace(chr(92), '/')).name or event.get('syscall')}"
        if len(steps) >= 2:
            first_sc = str(steps[0].get("syscall") or "openat")
            last_sc = str(steps[-1].get("syscall") or event.get("syscall") or "tcp_v4_connect")
            first_pat = re.escape(PurePosixPath(str(steps[0].get("target") or "")).name or str(steps[0].get("target") or ".*"))
            last_pat = re.escape(str(steps[-1].get("target") or target or ".*"))
            payload = {
                "stateful_rules": [
                    {
                        "name": rule_name,
                        "severity": "CRITICAL",
                        "window_seconds": 12,
                        "scope": "tree",
                        "mitre_tag": mitre,
                        "steps": [
                            {"syscall": first_sc, "pattern": first_pat, "description": f"First indicator ({first_sc})"},
                            {"syscall": last_sc, "pattern": last_pat, "description": f"Follow-on indicator ({last_sc})"},
                        ],
                    }
                ]
            }
            return yaml.safe_dump(payload, sort_keys=False).strip()

        return TriageAnalyzer._build_custom_rule_yaml(
            name=rule_name,
            pattern=PurePosixPath(target.replace("\\", "/")).name or target,
            syscall=str(event.get("syscall") or "any"),
            severity="CRITICAL",
            mitre_tag=mitre,
        )
