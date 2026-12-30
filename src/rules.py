"""Risk-scoring, MITRE ATT&CK enrichment, and live Rule Studio engine for X-Ray Vision v2.0."""

from __future__ import annotations

from collections import deque
from pathlib import Path, PurePosixPath
from typing import Any
import fnmatch
import re
import threading
import time
import uuid
import yaml

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules.yaml"

SEVERITY_SCORES = {
    "INFO": 10,
    "WARNING": 55,
    "CRITICAL": 92,
}

SEVERITY_RANK = {
    "INFO": 0,
    "WARNING": 1,
    "CRITICAL": 2,
}

VALID_SYSCALLS = {"openat", "execve", "tcp_v4_connect", "unlinkat", "memfd_create", "execveat", "io_uring_submit_req", "any"}
VALID_SEVERITIES = {"INFO", "WARNING", "CRITICAL"}

DEFAULT_MITRE = {
    "ssh_keys": "T1552.004 Private Keys",
    "credentials": "T1552.001 Credentials In Files",
    "passwd_shadow": "T1003.008 /etc/passwd and /etc/shadow",
    "system_discovery": "T1082 System Information Discovery",
    "unix_shell": "T1059.004 Unix Shell",
    "ingress_transfer": "T1105 Ingress Tool Transfer",
    "impact_encrypt": "T1486 Data Encrypted for Impact",
    "c2_protocol": "T1071 Application Layer Protocol",
    "file_deletion": "T1070.004 File Deletion",
    "fileless_exec": "T1620 Reflective Code Loading (Fileless Execution)",
    "iouring_evasion": "T1562.001 Impair Defenses (io_uring Async Evasion)",
}


def _mitre_for_path(pattern_or_target: str, mitre_map: dict[str, str], is_critical: bool) -> str:
    low = pattern_or_target.lower()
    if any(tok in low for tok in (".ssh", "id_rsa", "id_ed25519", "authorized_keys")):
        return mitre_map.get("ssh_keys", DEFAULT_MITRE["ssh_keys"])
    if any(tok in low for tok in ("/etc/passwd", "/etc/shadow", "passwd_copy")):
        return mitre_map.get("passwd_shadow", DEFAULT_MITRE["passwd_shadow"])
    if any(tok in low for tok in (".env", "cookies", "login data", ".aws", ".kube", ".gnupg")):
        return mitre_map.get("credentials", DEFAULT_MITRE["credentials"])
    if any(tok in low for tok in ("readme_recover", "documents/", "desktop/")):
        return mitre_map.get("impact_encrypt", DEFAULT_MITRE["impact_encrypt"])
    if not is_critical:
        return mitre_map.get("system_discovery", DEFAULT_MITRE["system_discovery"])
    return mitre_map.get("credentials", DEFAULT_MITRE["credentials"])


def _mitre_for_binary(binary: str, mitre_map: dict[str, str]) -> str:
    low = binary.lower()
    if low in ("curl", "wget"):
        return mitre_map.get("ingress_transfer", DEFAULT_MITRE["ingress_transfer"])
    if low in ("shred", "vssadmin", "openssl", "chmod"):
        return mitre_map.get("impact_encrypt", DEFAULT_MITRE["impact_encrypt"])
    return mitre_map.get("unix_shell", DEFAULT_MITRE["unix_shell"])


def format_raw_call(syscall: str, target: str, details: dict[str, Any]) -> str:
    """Render an authentic C-style syscall invocation for the Event Forensics Panel."""
    sc = (syscall or "").lower()
    if sc == "openat":
        flags = details.get("flags", "O_RDONLY")
        return f'openat(AT_FDCWD, "{target}", {flags})'
    if sc == "execve":
        args = str(details.get("args", "")).strip()
        if args:
            return f'execve("{target}", ["{target}", "{args}"], envp)'
        return f'execve("{target}", ["{target}"], envp)'
    if sc == "tcp_v4_connect":
        ip = str(details.get("ip", "")).strip()
        port = details.get("port")
        if (not ip or port is None) and ":" in target:
            host_part, _, port_part = target.rpartition(":")
            ip = ip or host_part.strip()
            port = port_part.strip()
        return f'tcp_v4_connect(sk, {{sin_family=AF_INET, sin_addr="{ip}", sin_port=htons({port})}}, 16)'
    if sc == "unlinkat":
        flags = details.get("flags", 0)
        return f'unlinkat(AT_FDCWD, "{target}", {flags})'
    if sc == "memfd_create":
        flags = details.get("flags", "MFD_CLOEXEC")
        return f'memfd_create("{target}", {flags})'
    if sc == "execveat":
        fd = details.get("fd", "memfd")
        flags = details.get("flags", "AT_EMPTY_PATH")
        return f'execveat({fd}, "{target}", argv, envp, {flags})'
    if sc == "io_uring_submit_req":
        op = details.get("opcode", target or "IORING_OP_SQE")
        return f'io_uring_submit_req(ring_fd, opcode={op}, target="{target}")'
    if sc == "lsm_file_open":
        return f'lsm_file_open("{target}") -> -EPERM'
    if sc == "exit":
        return f'exit_group(0) /* {target} */'
    return f'{syscall}("{target}")'


class RuleStore:
    """Thread-safe shared registry of built-in rule toggles and live custom watch rules."""

    def __init__(self, rules_path: str | Path | None = None) -> None:
        self.rules_path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
        self._lock = threading.RLock()
        self._raw = self._load_yaml(self.rules_path)
        self.profiles: dict[str, dict[str, Any]] = self._raw.get("profiles", {})
        if not self.profiles:
            raise ValueError(f"No policy profiles found in {self.rules_path}")

        self.mitre_map: dict[str, str] = {**DEFAULT_MITRE, **(self._raw.get("mitre_mappings") or {})}
        self._rule_states: dict[str, bool] = {}
        self._catalog: list[dict[str, Any]] = []
        self._custom_rules: list[dict[str, Any]] = []
        self._stateful_rules: list[dict[str, Any]] = []
        self._active_baseline: dict[str, Any] | None = None
        self._canary_manager: Any = None
        self._watchdog: Any = None
        self._on_persist: Any = None
        self._build_builtin_catalog()
        for sr in self._raw.get("stateful_rules") or []:
            if isinstance(sr, dict) and sr.get("steps"):
                self.add_stateful_rule(sr, override_id=str(sr.get("id") or "").strip() or None)
        for existing in self._raw.get("custom_rules") or []:
            if isinstance(existing, dict) and existing.get("pattern"):
                self.add_custom_rule(
                    pattern=str(existing["pattern"]),
                    syscall=str(existing.get("syscall", "any")),
                    severity=str(existing.get("severity", "CRITICAL")),
                    mitre_tag=str(existing.get("mitre_tag", "")),
                    name=str(existing.get("name", "")),
                    profile=str(existing.get("profile", "all")),
                )

    @staticmethod
    def _load_yaml(path: Path) -> dict[str, Any]:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"Invalid rules YAML structure in {path}")
        return data

    def _build_builtin_catalog(self) -> None:
        self._catalog = []
        for pname, cfg in self.profiles.items():
            # File sensitive paths (critical & warning)
            paths_cfg = cfg.get("sensitive_paths", {})
            crit_paths = paths_cfg.get("critical", [])
            warn_paths = paths_cfg.get("warning", [])
            if crit_paths:
                rid = f"{pname}:sensitive_path_critical"
                self._rule_states[rid] = True
                self._catalog.append({
                    "id": rid,
                    "profile": pname,
                    "name": "Critical Credential & Key File Access",
                    "syscall": "openat",
                    "pattern": ", ".join(crit_paths[:6]) + (f" (+{len(crit_paths)-6} more)" if len(crit_paths) > 6 else ""),
                    "severity": "CRITICAL",
                    "mitre_tag": self.mitre_map["ssh_keys"],
                    "custom": False,
                })
            if warn_paths:
                rid = f"{pname}:sensitive_path_warning"
                self._rule_states[rid] = True
                self._catalog.append({
                    "id": rid,
                    "profile": pname,
                    "name": "Monitored System & Config Path Read",
                    "syscall": "openat",
                    "pattern": ", ".join(warn_paths),
                    "severity": "WARNING",
                    "mitre_tag": self.mitre_map["system_discovery"],
                    "custom": False,
                })

            # Process exec rules
            proc_cfg = cfg.get("processes", {})
            crit_bins = proc_cfg.get("critical_binaries", [])
            warn_bins = proc_cfg.get("warning_binaries", [])
            if crit_bins:
                rid = f"{pname}:suspicious_binary_exec"
                self._rule_states[rid] = True
                self._catalog.append({
                    "id": rid,
                    "profile": pname,
                    "name": "High-Risk Binary Execution",
                    "syscall": "execve",
                    "pattern": ", ".join(crit_bins),
                    "severity": "CRITICAL",
                    "mitre_tag": self.mitre_map["ingress_transfer"],
                    "custom": False,
                })
            if warn_bins:
                rid = f"{pname}:monitored_binary_exec"
                self._rule_states[rid] = True
                self._catalog.append({
                    "id": rid,
                    "profile": pname,
                    "name": "Shell / Interpreter Subprocess Spawn",
                    "syscall": "execve",
                    "pattern": ", ".join(warn_bins),
                    "severity": "WARNING",
                    "mitre_tag": self.mitre_map["unix_shell"],
                    "custom": False,
                })

            # Network rules
            net_cfg = cfg.get("network", {})
            susp_ports = net_cfg.get("suspicious_ports", [])
            if susp_ports:
                rid = f"{pname}:suspicious_outbound_port"
                self._rule_states[rid] = True
                self._catalog.append({
                    "id": rid,
                    "profile": pname,
                    "name": "Flagged C2 / Backdoor Port Egress",
                    "syscall": "tcp_v4_connect",
                    "pattern": "ports: " + ", ".join(str(p) for p in susp_ports),
                    "severity": "CRITICAL",
                    "mitre_tag": self.mitre_map["c2_protocol"],
                    "custom": False,
                })
            rid_out = f"{pname}:unexpected_outbound_ip"
            self._rule_states[rid_out] = True
            self._catalog.append({
                "id": rid_out,
                "profile": pname,
                "name": "Unexpected Outbound IPv4 Connection",
                "syscall": "tcp_v4_connect",
                "pattern": f"non-allowlisted egress (allow={net_cfg.get('allowed_ips') or 'none'})",
                "severity": str(net_cfg.get("flag_unexpected_outbound", "CRITICAL")).upper(),
                "mitre_tag": self.mitre_map["c2_protocol"],
                "custom": False,
            })

            # Deletion burst rule
            burst_cfg = cfg.get("deletion_burst", {})
            rid_burst = f"{pname}:rapid_deletion_burst"
            self._rule_states[rid_burst] = True
            self._catalog.append({
                "id": rid_burst,
                "profile": pname,
                "name": "Rapid File-Deletion Burst (Ransomware)",
                "syscall": "unlinkat",
                "pattern": f">= {burst_cfg.get('max_deletes', 3)} deletes within {burst_cfg.get('window_seconds', 5)}s",
                "severity": str(burst_cfg.get("burst_severity", "CRITICAL")).upper(),
                "mitre_tag": self.mitre_map["impact_encrypt"],
                "custom": False,
            })

            rid_del = f"{pname}:file_deletion"
            self._rule_states[rid_del] = True
            self._catalog.append({
                "id": rid_del,
                "profile": pname,
                "name": "Single File Deletion Monitor",
                "syscall": "unlinkat",
                "pattern": "any unlinkat() call",
                "severity": str(burst_cfg.get("single_delete_severity", "WARNING")).upper(),
                "mitre_tag": self.mitre_map["file_deletion"],
                "custom": False,
            })

            # Modern evasion detection rules (fileless RAM exec & io_uring async bypass)
            rid_memfd = f"{pname}:fileless_memfd_exec"
            self._rule_states[rid_memfd] = True
            self._catalog.append({
                "id": rid_memfd,
                "profile": pname,
                "name": "Fileless RAM Staging (memfd_create)",
                "syscall": "memfd_create",
                "pattern": "any memfd_create() anonymous FD allocation",
                "severity": "CRITICAL",
                "mitre_tag": self.mitre_map["fileless_exec"],
                "custom": False,
            })
            rid_execveat = f"{pname}:fileless_execveat"
            self._rule_states[rid_execveat] = True
            self._catalog.append({
                "id": rid_execveat,
                "profile": pname,
                "name": "Fileless FD Execution (execveat)",
                "syscall": "execveat",
                "pattern": "execveat(AT_EMPTY_PATH / memfd)",
                "severity": "CRITICAL",
                "mitre_tag": self.mitre_map["fileless_exec"],
                "custom": False,
            })
            rid_iouring = f"{pname}:iouring_async_evasion"
            self._rule_states[rid_iouring] = True
            self._catalog.append({
                "id": rid_iouring,
                "profile": pname,
                "name": "Async io_uring Syscall Evasion",
                "syscall": "io_uring_submit_req",
                "pattern": "io_uring SQE async submission",
                "severity": "WARNING" if pname == "dev" else "CRITICAL",
                "mitre_tag": self.mitre_map["iouring_evasion"],
                "custom": False,
            })

    def is_rule_enabled(self, rule_id: str) -> bool:
        with self._lock:
            return self._rule_states.get(rule_id, True)

    def list_rules(self, profile: str | None = None) -> list[dict[str, Any]]:
        """Return all built-in, stateful, and custom rules with live enabled state."""
        with self._lock:
            items: list[dict[str, Any]] = []
            for entry in self._catalog:
                if profile and profile not in ("all", "") and entry["profile"] != profile:
                    continue
                copy = dict(entry)
                copy["enabled"] = self._rule_states.get(entry["id"], True)
                copy.setdefault("rule_type", "single")
                items.append(copy)
            for sr in self._stateful_rules:
                if profile and profile not in ("all", "") and sr["profile"] not in (profile, "all"):
                    continue
                items.append(dict(sr))
            for custom in self._custom_rules:
                if profile and profile not in ("all", "") and custom["profile"] not in (profile, "all"):
                    continue
                copy = dict(custom)
                copy.setdefault("rule_type", "single")
                items.append(copy)
            return items

    def list_custom_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(c) for c in self._custom_rules]

    def list_stateful_rules(self, only_enabled: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            items = [dict(r) for r in self._stateful_rules]
            if only_enabled:
                items = [r for r in items if r.get("enabled", True)]
            return items

    def add_stateful_rule(self, spec: dict[str, Any], override_id: str | None = None) -> dict[str, Any]:
        """Validate and register a multi-step sliding-window stateful rule."""
        if not isinstance(spec, dict):
            raise ValueError("Stateful rule spec must be a mapping")
        raw_steps = spec.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError("Stateful rule requires a non-empty 'steps' list")

        sev = str(spec.get("severity", "CRITICAL")).strip().upper()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{sev}'. Allowed: INFO, WARNING, CRITICAL")
        scope = str(spec.get("scope", "tree")).strip().lower()
        if scope not in ("pid", "tree"):
            scope = "tree"
        window_seconds = max(1.0, min(120.0, float(spec.get("window_seconds", 10))))

        steps: list[dict[str, Any]] = []
        for idx, st in enumerate(raw_steps, start=1):
            if not isinstance(st, dict):
                continue
            sc = str(st.get("syscall", "any")).strip().lower()
            pat = str(st.get("pattern", "")).strip()
            if pat:
                try:
                    re.compile(pat, re.IGNORECASE)
                except re.error as exc:
                    raise ValueError(f"Invalid regex in step {idx}: {exc}") from exc
            steps.append({
                "syscall": sc or "any",
                "pattern": pat,
                "min_count": max(1, int(st.get("min_count", 1))),
                "external_ip_only_for_net": bool(st.get("external_ip_only_for_net", False)),
                "description": str(st.get("description") or f"Step {idx}: {sc}"),
            })
        if not steps:
            raise ValueError("Stateful rule has no valid step definitions")

        rule_id = override_id or str(spec.get("id") or "").strip() or f"stateful:{uuid.uuid4().hex[:8]}"
        name = str(spec.get("name") or "").strip() or f"Stateful Chain {rule_id}"
        pattern_summary = " -> ".join(
            f"{s['syscall']}" + (f" (x{s['min_count']})" if s["min_count"] > 1 else "") + (f" [{s['pattern']}]" if s["pattern"] else "")
            for s in steps
        )
        rule_obj = {
            "id": rule_id,
            "profile": str(spec.get("profile") or "all").strip().lower(),
            "name": name,
            "syscall": "sequence",
            "pattern": pattern_summary,
            "severity": sev,
            "mitre_tag": str(spec.get("mitre_tag") or "Multi-Step Chain").strip(),
            "description": str(spec.get("description") or "").strip(),
            "window_seconds": window_seconds,
            "scope": scope,
            "steps": steps,
            "enabled": bool(spec.get("enabled", True)),
            "custom": not bool(override_id and str(override_id).startswith("stateful_")),
            "rule_type": "stateful",
        }
        with self._lock:
            for i, existing in enumerate(self._stateful_rules):
                if existing["id"] == rule_id:
                    self._stateful_rules[i] = rule_obj
                    return dict(rule_obj)
            self._stateful_rules.append(rule_obj)
        return dict(rule_obj)

    def apply_rule_yaml(self, yaml_text: str, persist: bool = False) -> list[dict[str, Any]]:
        """Parse and hot-reload single/custom or stateful rules from raw YAML text."""
        parsed = yaml.safe_load(yaml_text or "")
        if not parsed:
            raise ValueError("Rule YAML is empty")
        applied: list[dict[str, Any]] = []
        if isinstance(parsed, dict):
            if "custom_rules" in parsed and isinstance(parsed["custom_rules"], list):
                for item in parsed["custom_rules"]:
                    if isinstance(item, dict):
                        applied.append(self.add_custom_rule(
                            pattern=str(item.get("pattern") or ""),
                            syscall=str(item.get("syscall") or "any"),
                            severity=str(item.get("severity") or "CRITICAL"),
                            mitre_tag=str(item.get("mitre_tag") or ""),
                            name=str(item.get("name") or ""),
                            profile=str(item.get("profile") or "all"),
                        ))
            if "stateful_rules" in parsed and isinstance(parsed["stateful_rules"], list):
                for item in parsed["stateful_rules"]:
                    if isinstance(item, dict):
                        applied.append(self.add_stateful_rule(item))
            if not applied and parsed.get("steps"):
                applied.append(self.add_stateful_rule(parsed))
            elif not applied and parsed.get("pattern"):
                applied.append(self.add_custom_rule(
                    pattern=str(parsed.get("pattern") or ""),
                    syscall=str(parsed.get("syscall") or "any"),
                    severity=str(parsed.get("severity") or "CRITICAL"),
                    mitre_tag=str(parsed.get("mitre_tag") or ""),
                    name=str(parsed.get("name") or ""),
                    profile=str(parsed.get("profile") or "all"),
                ))
        elif isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                if item.get("steps"):
                    applied.append(self.add_stateful_rule(item))
                elif item.get("pattern"):
                    applied.append(self.add_custom_rule(
                        pattern=str(item.get("pattern") or ""),
                        syscall=str(item.get("syscall") or "any"),
                        severity=str(item.get("severity") or "CRITICAL"),
                        mitre_tag=str(item.get("mitre_tag") or ""),
                        name=str(item.get("name") or ""),
                        profile=str(item.get("profile") or "all"),
                    ))
        if not applied:
            raise ValueError("YAML must contain 'custom_rules', 'stateful_rules', a 'pattern' rule, or a 'steps' rule")

        if persist:
            with self._lock:
                self._raw["custom_rules"] = [
                    {k: c[k] for k in ("name", "pattern", "syscall", "severity", "profile", "mitre_tag") if k in c}
                    for c in self._custom_rules
                ]
                self._raw["stateful_rules"] = [
                    {
                        "id": s["id"],
                        "name": s["name"],
                        "severity": s["severity"],
                        "window_seconds": s["window_seconds"],
                        "scope": s["scope"],
                        "mitre_tag": s["mitre_tag"],
                        "description": s["description"],
                        "steps": s["steps"],
                    }
                    for s in self._stateful_rules
                ]
                self.rules_path.write_text(yaml.safe_dump(self._raw, sort_keys=False), encoding="utf-8")
                on_persist = self._on_persist
            if on_persist:
                on_persist()
        return applied

    def set_canary_manager(self, manager: Any) -> None:
        with self._lock:
            self._canary_manager = manager

    def set_watchdog(self, watchdog: Any) -> None:
        with self._lock:
            self._watchdog = watchdog

    def set_on_persist(self, callback: Any) -> None:
        with self._lock:
            self._on_persist = callback

    def apply_baseline_yaml(self, yaml_text: str, activate: bool = True) -> dict[str, Any]:
        """Parse and hot-reload an auto-generated AEGIS Baseline allowlist policy."""
        parsed = yaml.safe_load(yaml_text or "")
        if not isinstance(parsed, dict):
            raise ValueError("Baseline YAML must be a mapping")
        body = parsed.get("aegis_baseline") if isinstance(parsed.get("aegis_baseline"), dict) else parsed
        profile_name = str(body.get("profile_name") or f"baseline_{uuid.uuid4().hex[:6]}").strip()
        allowed_paths = [str(x).strip() for x in (body.get("allowed_paths") or []) if str(x).strip()]
        allowed_binaries = [str(x).strip().lower() for x in (body.get("allowed_binaries") or []) if str(x).strip()]
        allowed_endpoints = [str(x).strip() for x in (body.get("allowed_endpoints") or []) if str(x).strip()]
        deviation_sev = str(body.get("deviation_severity") or "WARNING").strip().upper()
        crit_sev = str(body.get("critical_deviation_severity") or "CRITICAL").strip().upper()
        if deviation_sev not in VALID_SEVERITIES:
            deviation_sev = "WARNING"
        if crit_sev not in VALID_SEVERITIES:
            crit_sev = "CRITICAL"

        baseline_obj = {
            "profile_name": profile_name,
            "mode": "baseline_allowlist",
            "source_session": str(body.get("source_session") or ""),
            "allowed_paths": allowed_paths,
            "allowed_binaries": allowed_binaries,
            "allowed_endpoints": allowed_endpoints,
            "deviation_severity": deviation_sev,
            "critical_deviation_severity": crit_sev,
            "enabled": bool(activate),
        }
        with self._lock:
            self._active_baseline = baseline_obj if activate else None
            self.profiles[profile_name] = {
                "description": f"Least-privilege baseline allowlist ({profile_name})",
                "mode": "baseline_allowlist",
                "baseline": dict(baseline_obj),
                "sensitive_paths": {"critical": [], "warning": []},
                "network": {"allowed_ips": [], "allowed_ports": [], "suspicious_ports": [], "flag_unexpected_outbound": crit_sev},
                "processes": {"critical_binaries": [], "warning_binaries": []},
                "deletion_burst": {"max_deletes": 3, "window_seconds": 5, "burst_severity": crit_sev, "single_delete_severity": deviation_sev},
            }
        return dict(baseline_obj)

    def get_active_baseline(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self._active_baseline) if self._active_baseline else None

    def clear_active_baseline(self) -> None:
        with self._lock:
            self._active_baseline = None

    def toggle_rule(self, rule_id: str, enabled: bool | None = None) -> dict[str, Any]:
        """Enable or disable a built-in, stateful, or custom rule live without server restart."""
        with self._lock:
            for entry in self._catalog:
                if entry["id"] == rule_id:
                    new_state = (not self._rule_states.get(rule_id, True)) if enabled is None else bool(enabled)
                    self._rule_states[rule_id] = new_state
                    out = dict(entry)
                    out["enabled"] = new_state
                    out.setdefault("rule_type", "single")
                    return out
            for sr in self._stateful_rules:
                if sr["id"] == rule_id:
                    new_state = (not sr["enabled"]) if enabled is None else bool(enabled)
                    sr["enabled"] = new_state
                    return dict(sr)
            for custom in self._custom_rules:
                if custom["id"] == rule_id:
                    new_state = (not custom["enabled"]) if enabled is None else bool(enabled)
                    custom["enabled"] = new_state
                    copy = dict(custom)
                    copy.setdefault("rule_type", "single")
                    return copy
        raise KeyError(f"Rule '{rule_id}' not found")

    def add_custom_rule(
        self,
        pattern: str,
        syscall: str = "any",
        severity: str = "CRITICAL",
        mitre_tag: str = "",
        name: str = "",
        profile: str = "all",
    ) -> dict[str, Any]:
        """Add a live custom watch rule that immediately evaluates against incoming telemetry."""
        pat = (pattern or "").strip()
        if not pat:
            raise ValueError("Rule pattern cannot be empty")
        sc = (syscall or "any").strip().lower()
        if sc not in VALID_SYSCALLS:
            raise ValueError(f"Invalid syscall '{sc}'. Allowed: {', '.join(sorted(VALID_SYSCALLS))}")
        sev = (severity or "CRITICAL").strip().upper()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{sev}'. Allowed: INFO, WARNING, CRITICAL")
        prof = (profile or "all").strip().lower()
        if prof != "all" and prof not in self.profiles:
            raise ValueError(f"Unknown profile '{prof}'. Allowed: all, {', '.join(sorted(self.profiles))}")

        rule_id = f"custom:{uuid.uuid4().hex[:8]}"
        rule_obj = {
            "id": rule_id,
            "profile": prof,
            "name": (name or "").strip() or f"Custom Watch: {pat}",
            "syscall": sc,
            "pattern": pat,
            "severity": sev,
            "mitre_tag": (mitre_tag or "").strip() or "Custom Policy",
            "enabled": True,
            "custom": True,
        }
        with self._lock:
            self._custom_rules.append(rule_obj)
        return dict(rule_obj)

    def match_custom_rule(self, profile: str, syscall: str, target: str, args_str: str) -> dict[str, Any] | None:
        haystack = f"{target} {args_str}".lower()
        sc = (syscall or "").lower()
        with self._lock:
            for rule in self._custom_rules:
                if not rule["enabled"]:
                    continue
                if rule["profile"] not in ("all", profile):
                    continue
                if rule["syscall"] not in ("any", sc):
                    continue
                if rule["pattern"].lower() in haystack:
                    return dict(rule)
        return None

    def clone_for_profile(self, profile: str) -> "RuleEngine":
        """Create a session-scoped RuleEngine sharing this store's live rules and toggles."""
        return RuleEngine(profile=profile, store=self)


class RuleEngine:
    """Evaluates normalized syscall events against configurable YAML profiles and custom rules."""

    def __init__(
        self,
        rules_path: str | Path | None = None,
        profile: str = "strict",
        store: RuleStore | None = None,
    ) -> None:
        self.store = store or RuleStore(rules_path=rules_path)
        self.rules_path = self.store.rules_path
        self.profiles = self.store.profiles
        self._lock = threading.RLock()
        self._delete_times: deque[int] = deque()
        self._pid_parent: dict[int, int] = {}
        self._pid_windows: dict[int, deque[dict[str, Any]]] = {}
        self._tree_windows: dict[int, deque[dict[str, Any]]] = {}
        self.profile_name: str = ""
        self._active_profile: dict[str, Any] = {}
        self.set_profile(profile)

    def list_profiles(self) -> dict[str, str]:
        """Return mapping of profile name -> human-readable description."""
        return {
            name: str(cfg.get("description", ""))
            for name, cfg in self.profiles.items()
        }

    def list_rules(self, profile: str | None = None) -> list[dict[str, Any]]:
        return self.store.list_rules(profile=profile)

    def toggle_rule(self, rule_id: str, enabled: bool | None = None) -> dict[str, Any]:
        return self.store.toggle_rule(rule_id, enabled=enabled)

    def add_custom_rule(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.add_custom_rule(**kwargs)

    def set_profile(self, profile: str) -> None:
        """Switch active policy profile and reset rolling deletion burst tracker."""
        with self._lock:
            if profile not in self.profiles:
                valid = ", ".join(sorted(self.profiles))
                raise ValueError(f"Unknown policy profile '{profile}'. Valid profiles: {valid}")
            self.profile_name = profile
            self._active_profile = self.profiles[profile]
            self._delete_times.clear()

    def reset_state(self) -> None:
        """Reset stateful counters (deletion burst + sliding windows) for a new session."""
        with self._lock:
            self._delete_times.clear()
            self._pid_parent.clear()
            self._pid_windows.clear()
            self._tree_windows.clear()

    def _root_pid(self, pid: int) -> int:
        cur = int(pid or 0)
        seen: set[int] = set()
        while cur in self._pid_parent and cur not in seen:
            seen.add(cur)
            parent = self._pid_parent[cur]
            if not parent or parent == cur or parent not in self._pid_parent:
                return parent if parent in self._pid_parent else cur
            cur = parent
        return cur

    @staticmethod
    def _is_external_target(target: str) -> bool:
        host, _, _ = str(target or "").rpartition(":")
        low = host.strip().lower()
        return bool(low) and low not in ("127.0.0.1", "localhost", "::1", "0.0.0.0")

    @staticmethod
    def _step_matches(step: dict[str, Any], rec: dict[str, Any]) -> bool:
        sc_spec = str(step.get("syscall") or "any").lower()
        rec_sc = str(rec.get("syscall") or "").lower()
        if sc_spec != "any":
            allowed_scs = {part.strip() for part in sc_spec.split("|") if part.strip()}
            if rec_sc not in allowed_scs:
                return False
        if step.get("external_ip_only_for_net") and rec_sc == "tcp_v4_connect":
            if not RuleEngine._is_external_target(rec.get("target", "")):
                return False
        pat = str(step.get("pattern") or "")
        if pat:
            hay = f"{rec.get('target', '')} {rec.get('args', '')}".strip()
            if not re.search(pat, hay, re.IGNORECASE):
                return False
        return True

    def _eval_stateful(self, rec: dict[str, Any], ts_ms: int) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Evaluate enabled stateful multi-step rules over per-PID / process-tree windows."""
        pid = int(rec.get("pid", 0))
        if pid <= 0:
            return None, []
        ppid = int(rec.get("ppid", 0))
        if pid and ppid and ppid != pid:
            self._pid_parent[pid] = ppid
        root = self._root_pid(pid)

        pid_buf = self._pid_windows.setdefault(pid, deque(maxlen=250))
        tree_buf = self._tree_windows.setdefault(root, deque(maxlen=400))
        pid_buf.append(rec)
        tree_buf.append(rec)

        max_window_ms = 120_000
        cutoff_max = ts_ms - max_window_ms
        while pid_buf and pid_buf[0]["timestamp_ms"] < cutoff_max:
            pid_buf.popleft()
        while tree_buf and tree_buf[0]["timestamp_ms"] < cutoff_max:
            tree_buf.popleft()

        for rule in self.store.list_stateful_rules(only_enabled=True):
            if rule["profile"] not in ("all", self.profile_name):
                continue
            window_ms = int(float(rule.get("window_seconds", 10)) * 1000)
            cutoff = ts_ms - window_ms
            buf = pid_buf if rule.get("scope") == "pid" else tree_buf
            candidates = [e for e in buf if e["timestamp_ms"] > cutoff]
            steps = rule.get("steps") or []
            if not steps:
                continue

            # Single-step count-based stateful rule (e.g., Ransomware 3+ unlinkat calls)
            if len(steps) == 1:
                st = steps[0]
                if not self._step_matches(st, rec):
                    continue
                matches = [e for e in candidates if self._step_matches(st, e)]
                if len(matches) >= int(st.get("min_count", 1)):
                    tail = matches[-int(st.get("min_count", 1)):]
                    step_records = [
                        {
                            "step": i + 1,
                            "pid": m["pid"],
                            "comm": m["comm"],
                            "syscall": m["syscall"],
                            "target": m["target"],
                            "timestamp": m["timestamp"],
                            "timestamp_ms": m["timestamp_ms"],
                            "description": st.get("description", ""),
                        }
                        for i, m in enumerate(tail)
                    ]
                    return rule, step_records
                continue

            # Ordered multi-step sequence: current event MUST satisfy the final step.
            final_step = steps[-1]
            if not self._step_matches(final_step, rec):
                continue

            matched_items: list[tuple[dict[str, Any], dict[str, Any]]] = []
            search_idx = 0
            all_prior_ok = True
            prior_pool = candidates[:-1]
            for st in steps[:-1]:
                found = None
                while search_idx < len(prior_pool):
                    cand = prior_pool[search_idx]
                    search_idx += 1
                    if self._step_matches(st, cand):
                        found = cand
                        break
                if found is None:
                    all_prior_ok = False
                    break
                matched_items.append((st, found))

            if all_prior_ok:
                matched_items.append((final_step, rec))
                step_records = [
                    {
                        "step": i + 1,
                        "pid": m["pid"],
                        "comm": m["comm"],
                        "syscall": m["syscall"],
                        "target": m["target"],
                        "timestamp": m["timestamp"],
                        "timestamp_ms": m["timestamp_ms"],
                        "description": st.get("description", ""),
                    }
                    for i, (st, m) in enumerate(matched_items)
                ]
                return rule, step_records

        return None, []

    @staticmethod
    def _eval_baseline(syscall: str, category: str, target: str, baseline: dict[str, Any]) -> tuple[str, int, str, str, str] | None:
        dev_sev = baseline.get("deviation_severity", "WARNING")
        crit_sev = baseline.get("critical_deviation_severity", "CRITICAL")
        norm_target = target.replace("\\", "/")

        if syscall == "openat" or category == "file":
            allowed = baseline.get("allowed_paths") or []
            if any(fnmatch.fnmatch(norm_target, pat) or norm_target == pat for pat in allowed):
                return None
            return (
                dev_sev,
                SEVERITY_SCORES.get(dev_sev, 55),
                f"baseline_deviation:{baseline['profile_name']}",
                f"Path outside baseline allowlist: '{target}'",
                "T1083 File and Directory Discovery",
            )
        if syscall == "execve" or category == "process":
            if syscall == "exit":
                return None
            binary = PurePosixPath(norm_target).name.lower() if norm_target else ""
            allowed_bins = set(baseline.get("allowed_binaries") or [])
            if binary in allowed_bins or norm_target.lower() in allowed_bins:
                return None
            return (
                crit_sev,
                92,
                f"baseline_deviation:{baseline['profile_name']}",
                f"Unauthorized binary execution outside baseline: '{binary or target}'",
                "T1059 Command and Scripting Interpreter",
            )
        if syscall == "tcp_v4_connect" or category == "network":
            allowed_eps = set(baseline.get("allowed_endpoints") or [])
            if target in allowed_eps:
                return None
            return (
                crit_sev,
                94,
                f"baseline_deviation:{baseline['profile_name']}",
                f"Unauthorized outbound endpoint outside baseline: '{target}'",
                "T1071 Application Layer Protocol",
            )
        if syscall == "unlinkat" or category == "delete":
            return (
                crit_sev,
                90,
                f"baseline_deviation:{baseline['profile_name']}",
                f"Unexpected file deletion outside baseline: '{target}'",
                "T1070.004 File Deletion",
            )
        return None

    def _enabled(self, suffix: str) -> bool:
        return self.store.is_rule_enabled(f"{self.profile_name}:{suffix}")

    def evaluate(self, event: dict[str, Any]) -> dict[str, Any]:
        """Classify an event as INFO, WARNING, or CRITICAL with MITRE tag and raw syscall call."""
        enriched = dict(event)
        syscall = str(enriched.get("syscall", "")).lower()
        category = str(enriched.get("category", "")).lower()
        target = str(enriched.get("target", ""))
        details = enriched.get("details") or {}
        if not isinstance(details, dict):
            details = {}

        if not category:
            category = self._infer_category(syscall)
            enriched["category"] = category

        ts_ms = enriched.get("timestamp_ms")
        if ts_ms is None:
            ts_ms = int(time.time() * 1000)
            enriched["timestamp_ms"] = ts_ms
        else:
            ts_ms = int(ts_ms)

        args_str = str(details.get("args", ""))
        raw_call = format_raw_call(syscall, target, details)

        canary_tripped = bool(enriched.get("canary_tripped", False))
        sensor_tamper = bool(enriched.get("sensor_tamper", False))

        with self._lock:
            # 0a. Sensor Self-Protection (Anti-Tamper Watchdog)
            wd = self.store._watchdog
            tamper_hit = wd.check_event_for_tamper(enriched) if wd is not None else None
            # 0b. Canary / Honeypot Tripwire Files
            cm = self.store._canary_manager
            canary_hit = (
                cm.matches(target)
                if (cm is not None and (syscall in ("openat", "unlinkat") or category in ("file", "delete")))
                else None
            )

            # 1. Check live custom watch rules first so user-added rules take immediate priority.
            custom_hit = self.store.match_custom_rule(self.profile_name, syscall, target, args_str)
            if tamper_hit:
                sensor_tamper = True
                severity = "CRITICAL"
                risk_score = 100
                rule_matched = tamper_hit["rule_matched"]
                reason = tamper_hit["reason"]
                mitre_tag = tamper_hit["mitre_tag"]
            elif canary_hit:
                canary_tripped = True
                severity = "CRITICAL"
                risk_score = 100
                rule_matched = "canary_tripwire"
                reason = f"CANARY TRIPPED: Unauthorized {syscall or category} on honeypot file '{target}'"
                mitre_tag = canary_hit["mitre_delete"] if syscall == "unlinkat" else canary_hit["mitre_open"]
            elif custom_hit:
                severity = custom_hit["severity"]
                risk_score = SEVERITY_SCORES.get(severity, 90)
                if severity == "CRITICAL":
                    risk_score = 98
                rule_matched = custom_hit["id"]
                reason = f"Custom watch rule '{custom_hit['name']}' matched '{custom_hit['pattern']}'"
                mitre_tag = custom_hit["mitre_tag"]
            else:
                cfg = self._active_profile
                severity = "INFO"
                risk_score = SEVERITY_SCORES["INFO"]
                rule_matched = "baseline_telemetry"
                reason = f"Observed {syscall or category} activity"
                mitre_tag = ""

                if syscall in ("memfd_create", "execveat", "io_uring_submit_req") or category == "evasion":
                    severity, risk_score, rule_matched, reason, mitre_tag = self._eval_evasion(syscall, target, details, cfg)
                elif syscall == "openat" or category == "file":
                    severity, risk_score, rule_matched, reason, mitre_tag = self._eval_file(target, cfg)
                elif syscall == "execve" or category == "process":
                    severity, risk_score, rule_matched, reason, mitre_tag = self._eval_process(target, details, cfg)
                elif syscall == "tcp_v4_connect" or category == "network":
                    severity, risk_score, rule_matched, reason, mitre_tag = self._eval_network(target, details, cfg)
                elif syscall == "unlinkat" or category == "delete":
                    severity, risk_score, rule_matched, reason, mitre_tag = self._eval_delete(target, ts_ms, cfg)
                elif syscall == "exit":
                    severity = "INFO"
                    risk_score = 5
                    rule_matched = "process_exit"
                    reason = f"Process {enriched.get('comm', '')} exited cleanly"

                # Check active baseline allowlist deviations if a generated baseline is enabled.
                active_bl = (
                    self._active_profile.get("baseline")
                    if self._active_profile.get("mode") == "baseline_allowlist"
                    else self.store.get_active_baseline()
                )
                if active_bl and active_bl.get("enabled", True):
                    bl_hit = self._eval_baseline(syscall, category, target, active_bl)
                    if bl_hit and SEVERITY_RANK.get(bl_hit[0], 0) >= SEVERITY_RANK.get(severity, 0):
                        severity, risk_score, rule_matched, reason, mitre_tag = bl_hit

            # Evaluate stateful multi-step rules over sliding per-PID / process-tree windows.
            rec = {
                "pid": int(enriched.get("pid", 0)),
                "ppid": int(enriched.get("ppid", 0)),
                "comm": str(enriched.get("comm", "")),
                "syscall": syscall,
                "category": category,
                "target": target,
                "args": args_str,
                "timestamp": str(enriched.get("timestamp") or ""),
                "timestamp_ms": ts_ms,
            }
            st_rule, matched_steps = self._eval_stateful(rec, ts_ms)
            rule_type = "single"
            if st_rule and not custom_hit and not canary_tripped and not sensor_tamper:
                rule_type = "stateful"
                st_sev = str(st_rule.get("severity", "CRITICAL")).upper()
                if SEVERITY_RANK.get(st_sev, 0) >= SEVERITY_RANK.get(severity, 0):
                    severity = st_sev
                risk_score = max(risk_score, 98 if severity == "CRITICAL" else 75)
                # Preserve rapid_deletion_burst rule_matched when already triggered so existing assertions stay intact.
                if rule_matched != "rapid_deletion_burst":
                    rule_matched = st_rule["id"]
                mitre_tag = st_rule.get("mitre_tag") or mitre_tag
                reason = f"Stateful chain '{st_rule['name']}' matched {len(matched_steps)} steps ({st_rule.get('description') or reason})"
                enriched["stateful_rule_id"] = st_rule["id"]
                enriched["stateful_rule_name"] = st_rule["name"]

        in_kernel_killed = bool(enriched.get("in_kernel_killed", False))
        blocked_in_kernel = bool(enriched.get("blocked_in_kernel", False) or in_kernel_killed)
        block_method = str(
            enriched.get("block_method")
            or ("SIGKILL" if in_kernel_killed else ("SIGSTOP" if blocked_in_kernel else "none"))
        )
        if in_kernel_killed or canary_tripped or sensor_tamper:
            severity = "CRITICAL"
            risk_score = 100
        elif blocked_in_kernel:
            severity = "CRITICAL"
            risk_score = max(risk_score, 95)

        is_evasion = bool(
            enriched.get("evasion", False)
            or syscall in ("memfd_create", "execveat", "io_uring_submit_req")
            or category == "evasion"
        )

        enriched["severity"] = severity
        enriched["risk_score"] = risk_score
        enriched["rule_matched"] = rule_matched
        enriched["rule_type"] = rule_type
        enriched["matched_steps"] = matched_steps
        enriched["reason"] = reason
        enriched["mitre_tag"] = mitre_tag
        enriched["raw_call"] = raw_call
        enriched["policy_profile"] = self.profile_name
        enriched["evasion"] = is_evasion
        enriched["blocked_in_kernel"] = blocked_in_kernel
        enriched["in_kernel_killed"] = in_kernel_killed
        enriched["block_method"] = block_method
        enriched["canary_tripped"] = canary_tripped
        enriched["sensor_tamper"] = sensor_tamper
        return enriched

    @staticmethod
    def _infer_category(syscall: str) -> str:
        if syscall in ("memfd_create", "execveat", "io_uring_submit_req"):
            return "evasion"
        if syscall == "openat":
            return "file"
        if syscall in ("execve", "exit", "fork"):
            return "process"
        if syscall in ("tcp_v4_connect", "connect"):
            return "network"
        if syscall == "unlinkat":
            return "delete"
        return "file"

    def _eval_evasion(
        self,
        syscall: str,
        target: str,
        details: dict[str, Any],
        cfg: dict[str, Any],
    ) -> tuple[str, int, str, str, str]:
        mitre_map = self.store.mitre_map
        sc = (syscall or "").lower()
        if sc == "memfd_create":
            if not self._enabled("fileless_memfd_exec"):
                return ("INFO", 15, "fileless_memfd_disabled", f"memfd_create('{target}') observed (rule disabled)", "")
            return (
                "CRITICAL",
                95,
                "fileless_memfd_exec",
                f"Fileless in-memory file staging detected via memfd_create('{target}')",
                mitre_map.get("fileless_exec", DEFAULT_MITRE["fileless_exec"]),
            )
        if sc == "execveat":
            if not self._enabled("fileless_execveat"):
                return ("INFO", 15, "fileless_execveat_disabled", f"execveat('{target}') observed (rule disabled)", "")
            return (
                "CRITICAL",
                96,
                "fileless_execveat",
                f"Fileless payload execution attempted via execveat('{target}')",
                mitre_map.get("fileless_exec", DEFAULT_MITRE["fileless_exec"]),
            )
        if sc == "io_uring_submit_req":
            if not self._enabled("iouring_async_evasion"):
                return ("INFO", 15, "iouring_disabled", f"io_uring submission observed (rule disabled)", "")
            sev = "WARNING" if self.profile_name == "dev" else "CRITICAL"
            score = 72 if sev == "WARNING" else 93
            op = details.get("opcode") or target
            return (
                sev,
                score,
                "iouring_async_evasion",
                f"Async io_uring syscall-evasion submission detected ({op})",
                mitre_map.get("iouring_evasion", DEFAULT_MITRE["iouring_evasion"]),
            )
        return (
            "CRITICAL",
            94,
            "evasion_detected",
            f"Kernel evasion technique detected: {sc}({target})",
            mitre_map.get("iouring_evasion", DEFAULT_MITRE["iouring_evasion"]),
        )

    def _eval_file(self, target: str, cfg: dict[str, Any]) -> tuple[str, int, str, str, str]:
        paths_cfg = cfg.get("sensitive_paths", {})
        target_norm = target.replace("\\", "/")
        target_lower = target_norm.lower()
        mitre_map = self.store.mitre_map

        if self._enabled("sensitive_path_critical"):
            for pattern in paths_cfg.get("critical", []):
                if pattern.lower() in target_lower:
                    return (
                        "CRITICAL",
                        95,
                        "sensitive_path_critical",
                        f"Sensitive credential/system path accessed (matched '{pattern}')",
                        _mitre_for_path(pattern, mitre_map, is_critical=True),
                    )

        if self._enabled("sensitive_path_warning"):
            for pattern in paths_cfg.get("warning", []):
                if pattern.lower() in target_lower:
                    return (
                        "WARNING",
                        52,
                        "sensitive_path_warning",
                        f"Monitored configuration/system path accessed (matched '{pattern}')",
                        _mitre_for_path(pattern, mitre_map, is_critical=False),
                    )

        return ("INFO", 10, "file_access_benign", "Standard file access", "")

    def _eval_process(self, target: str, details: dict[str, Any], cfg: dict[str, Any]) -> tuple[str, int, str, str, str]:
        proc_cfg = cfg.get("processes", {})
        target_norm = target.replace("\\", "/")
        binary = PurePosixPath(target_norm).name.lower() if target_norm else ""
        args_str = str(details.get("args", "")).lower()
        mitre_map = self.store.mitre_map

        critical_bins = {b.lower() for b in proc_cfg.get("critical_binaries", [])}
        warning_bins = {b.lower() for b in proc_cfg.get("warning_binaries", [])}

        if self._enabled("suspicious_binary_exec") and binary in critical_bins:
            return (
                "CRITICAL",
                90,
                "suspicious_binary_exec",
                f"High-risk binary executed: '{binary}'",
                _mitre_for_binary(binary, mitre_map),
            )

        if any(token in args_str for token in ("id_rsa", ".ssh", "/etc/passwd", "/etc/shadow", "4444", "nc ", "-e /bin/sh")):
            return (
                "CRITICAL",
                88,
                "suspicious_exec_args",
                f"Suspicious command arguments passed to '{binary or target}'",
                mitre_map.get("unix_shell", DEFAULT_MITRE["unix_shell"]),
            )

        if self._enabled("monitored_binary_exec") and binary in warning_bins:
            return (
                "WARNING",
                55,
                "monitored_binary_exec",
                f"Shell or interpreter subprocess spawned: '{binary}'",
                _mitre_for_binary(binary, mitre_map),
            )

        return ("INFO", 18, "process_exec_benign", f"Child process executed: '{binary or target}'", "")

    def _eval_network(self, target: str, details: dict[str, Any], cfg: dict[str, Any]) -> tuple[str, int, str, str, str]:
        net_cfg = cfg.get("network", {})
        mitre_map = self.store.mitre_map
        ip = str(details.get("ip", "")).strip()
        port_raw = details.get("port")

        if (not ip or port_raw is None) and ":" in target:
            host_part, _, port_part = target.rpartition(":")
            ip = ip or host_part.strip()
            try:
                port_raw = int(port_part)
            except ValueError:
                port_raw = None

        port = int(port_raw) if port_raw is not None else 0
        allowed_ips = {str(x) for x in net_cfg.get("allowed_ips", [])}
        allowed_ports = {int(x) for x in net_cfg.get("allowed_ports", [])}
        suspicious_ports = {int(x) for x in net_cfg.get("suspicious_ports", [])}
        unexpected_sev = str(net_cfg.get("flag_unexpected_outbound", "CRITICAL")).upper()

        if self._enabled("suspicious_outbound_port") and port in suspicious_ports:
            return (
                "CRITICAL",
                96,
                "suspicious_outbound_port",
                f"Outbound connection to flagged C2/backdoor port {port} ({ip})",
                mitre_map.get("c2_protocol", DEFAULT_MITRE["c2_protocol"]),
            )

        if ip in allowed_ips or (port in allowed_ports and ip in ("127.0.0.1", "localhost")):
            return (
                "INFO",
                15,
                "network_allowed",
                f"Allowed local/standard connection to {ip}:{port}",
                "",
            )

        if not self._enabled("unexpected_outbound_ip"):
            return ("INFO", 15, "network_rule_disabled", f"Outbound IPv4 connection to {ip}:{port} (rule disabled)", "")

        score = SEVERITY_SCORES.get(unexpected_sev, 75)
        if unexpected_sev == "CRITICAL":
            score = 86
        return (
            unexpected_sev,
            score,
            "unexpected_outbound_ip",
            f"Unexpected outbound IPv4 connection to {ip}:{port}",
            mitre_map.get("c2_protocol", DEFAULT_MITRE["c2_protocol"]),
        )

    def _eval_delete(self, target: str, ts_ms: int, cfg: dict[str, Any]) -> tuple[str, int, str, str, str]:
        burst_cfg = cfg.get("deletion_burst", {})
        mitre_map = self.store.mitre_map
        max_deletes = int(burst_cfg.get("max_deletes", 3))
        window_ms = int(float(burst_cfg.get("window_seconds", 5)) * 1000)
        burst_sev = str(burst_cfg.get("burst_severity", "CRITICAL")).upper()
        single_sev = str(burst_cfg.get("single_delete_severity", "WARNING")).upper()

        cutoff = ts_ms - window_ms
        while self._delete_times and self._delete_times[0] < cutoff:
            self._delete_times.popleft()
        self._delete_times.append(ts_ms)

        count = len(self._delete_times)
        if self._enabled("rapid_deletion_burst") and count >= max_deletes:
            return (
                burst_sev,
                97,
                "rapid_deletion_burst",
                f"Rapid file-deletion burst detected: {count} files deleted within {window_ms // 1000}s",
                mitre_map.get("impact_encrypt", DEFAULT_MITRE["impact_encrypt"]),
            )

        target_lower = target.replace("\\", "/").lower()
        for pattern in cfg.get("sensitive_paths", {}).get("critical", []):
            if pattern.lower() in target_lower:
                return (
                    "CRITICAL",
                    94,
                    "sensitive_file_deleted",
                    f"Attempted deletion of sensitive path (matched '{pattern}')",
                    mitre_map.get("impact_encrypt", DEFAULT_MITRE["impact_encrypt"]),
                )

        if not self._enabled("file_deletion"):
            return ("INFO", 10, "file_deletion_disabled", f"File deletion observed ({count} in window)", "")

        score = SEVERITY_SCORES.get(single_sev, 50)
        mitre = mitre_map.get("file_deletion", DEFAULT_MITRE["file_deletion"]) if single_sev != "INFO" else ""
        return (
            single_sev,
            score,
            "file_deletion",
            f"File deletion attempt ({count}/{max_deletes} in {window_ms // 1000}s window)",
            mitre,
        )


def _generalize_path(path_str: str) -> str:
    clean = str(path_str or "").replace("\\", "/")
    if not clean:
        return clean
    if clean.startswith("/usr/lib/"):
        parts = clean.split("/")
        return "/".join(parts[:4]) + "/*" if len(parts) > 4 else "/usr/lib/*"
    if clean.startswith("/tmp/") or clean.startswith("/var/tmp/"):
        parts = clean.split("/")
        return "/".join(parts[:3]) + "/*" if len(parts) > 3 else f"/{parts[1]}/*"
    return clean


def generate_baseline_profile(session: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate an AEGIS least-privilege YAML allowlist and Linux Seccomp JSON from a session."""
    sid = str(session.get("id") or "custom").replace(" ", "_")
    profile_name = f"baseline_{sid}"

    allowed_paths = sorted({_generalize_path(e.get("target", "")) for e in events if e.get("category") == "file" and e.get("target")})
    allowed_binaries = sorted({
        PurePosixPath(str(e.get("target", "")).replace("\\", "/")).name.lower()
        for e in events
        if e.get("syscall") == "execve" and e.get("target")
    })
    allowed_endpoints = sorted({
        str(e.get("target", ""))
        for e in events
        if e.get("category") == "network" and e.get("target")
    })
    observed_syscalls = sorted({str(e.get("syscall", "")).lower() for e in events if e.get("syscall")})
    # Standard Linux runtime syscalls required for a process to execute cleanly under Seccomp
    baseline_seccomp_syscalls = sorted(
        set(observed_syscalls)
        | {"read", "write", "close", "fstat", "mmap", "mprotect", "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "exit_group", "futex"}
    )

    baseline_doc = {
        "aegis_baseline": {
            "profile_name": profile_name,
            "mode": "baseline_allowlist",
            "source_session": sid,
            "source_command": str(session.get("command") or ""),
            "allowed_paths": allowed_paths,
            "allowed_binaries": allowed_binaries,
            "allowed_endpoints": allowed_endpoints,
            "deviation_severity": "WARNING",
            "critical_deviation_severity": "CRITICAL",
        }
    }
    baseline_yaml = yaml.safe_dump(baseline_doc, sort_keys=False)

    seccomp_json = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
        "syscalls": [
            {
                "names": baseline_seccomp_syscalls,
                "action": "SCMP_ACT_ALLOW",
                "comment": f"Auto-generated by AEGIS from session {sid}",
            }
        ],
    }

    return {
        "profile_name": profile_name,
        "stats": {
            "paths_count": len(allowed_paths),
            "binaries_count": len(allowed_binaries),
            "endpoints_count": len(allowed_endpoints),
            "syscalls_count": len(baseline_seccomp_syscalls),
        },
        "baseline_yaml": baseline_yaml,
        "seccomp_json": seccomp_json,
    }


def compute_risk_from_counts(critical_count: int, warning_count: int) -> str:
    """Map aggregate alert counts to SAFE, SUSPICIOUS, or MALICIOUS."""
    if critical_count > 0:
        return "MALICIOUS"
    if warning_count > 0:
        return "SUSPICIOUS"
    return "SAFE"


def compute_risk_status(events: list[dict[str, Any]]) -> str:
    """Compute overall risk status across a sequence of evaluated events."""
    critical = sum(1 for e in events if str(e.get("severity", "")).upper() == "CRITICAL")
    warning = sum(1 for e in events if str(e.get("severity", "")).upper() == "WARNING")
    return compute_risk_from_counts(critical, warning)
