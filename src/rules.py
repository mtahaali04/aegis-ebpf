"""Risk-scoring, MITRE ATT&CK enrichment, and live Rule Studio engine for X-Ray Vision v2.0."""

from __future__ import annotations

from collections import deque
from pathlib import Path, PurePosixPath
from typing import Any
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

VALID_SYSCALLS = {"openat", "execve", "tcp_v4_connect", "unlinkat", "any"}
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
        self._build_builtin_catalog()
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

    def is_rule_enabled(self, rule_id: str) -> bool:
        with self._lock:
            return self._rule_states.get(rule_id, True)

    def list_rules(self, profile: str | None = None) -> list[dict[str, Any]]:
        """Return all built-in and custom rules with their current live enabled state."""
        with self._lock:
            items: list[dict[str, Any]] = []
            for entry in self._catalog:
                if profile and profile not in ("all", "") and entry["profile"] != profile:
                    continue
                copy = dict(entry)
                copy["enabled"] = self._rule_states.get(entry["id"], True)
                items.append(copy)
            for custom in self._custom_rules:
                if profile and profile not in ("all", "") and custom["profile"] not in (profile, "all"):
                    continue
                items.append(dict(custom))
            return items

    def list_custom_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(c) for c in self._custom_rules]

    def toggle_rule(self, rule_id: str, enabled: bool | None = None) -> dict[str, Any]:
        """Enable or disable a built-in or custom rule live without server restart."""
        with self._lock:
            for entry in self._catalog:
                if entry["id"] == rule_id:
                    new_state = (not self._rule_states.get(rule_id, True)) if enabled is None else bool(enabled)
                    self._rule_states[rule_id] = new_state
                    out = dict(entry)
                    out["enabled"] = new_state
                    return out
            for custom in self._custom_rules:
                if custom["id"] == rule_id:
                    new_state = (not custom["enabled"]) if enabled is None else bool(enabled)
                    custom["enabled"] = new_state
                    return dict(custom)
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
        """Reset stateful counters (e.g., deletion burst window) for a new session."""
        with self._lock:
            self._delete_times.clear()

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

        with self._lock:
            # 1. Check live custom watch rules first so user-added rules take immediate priority.
            custom_hit = self.store.match_custom_rule(self.profile_name, syscall, target, args_str)
            if custom_hit:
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

                if syscall == "openat" or category == "file":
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

        enriched["severity"] = severity
        enriched["risk_score"] = risk_score
        enriched["rule_matched"] = rule_matched
        enriched["reason"] = reason
        enriched["mitre_tag"] = mitre_tag
        enriched["raw_call"] = raw_call
        enriched["policy_profile"] = self.profile_name
        return enriched

    @staticmethod
    def _infer_category(syscall: str) -> str:
        if syscall == "openat":
            return "file"
        if syscall in ("execve", "exit", "fork"):
            return "process"
        if syscall in ("tcp_v4_connect", "connect"):
            return "network"
        if syscall == "unlinkat":
            return "delete"
        return "file"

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
