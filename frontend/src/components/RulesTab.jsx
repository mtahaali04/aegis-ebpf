import React, { useEffect, useMemo, useState } from "react";
import { Bell, Check, Download, Flame, Link2, Send, ShieldPlus } from "lucide-react";

const PROFILE_FILTERS = [
  { id: "all", label: "All Profiles" },
  { id: "strict", label: "Strict" },
  { id: "dev", label: "Dev" },
  { id: "ransomware_watch", label: "Ransomware Watch" },
];

function downloadTextFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function RulesTab({
  rules,
  ruleProfileFilter,
  setRuleProfileFilter,
  onToggleRule,
  onAddCustomRule,
  onShowToast,
  webhookConfig,
  onSaveWebhook,
  onTestWebhook,
  sessionsList,
  activeBaseline,
  generatedProfile,
  onGenerateBaseline,
  onApplyBaseline,
  canaryStatus,
  onToggleCanaries,
  onSimulateCanaryTrip,
}) {
  const [name, setName] = useState("");
  const [pattern, setPattern] = useState("");
  const [syscall, setSyscall] = useState("any");
  const [severity, setSeverity] = useState("CRITICAL");
  const [profile, setProfile] = useState("all");
  const [mitreTag, setMitreTag] = useState("");

  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [webhookStatus, setWebhookStatus] = useState("");
  const [testingHook, setTestingHook] = useState(false);
  const [genSessionSel, setGenSessionSel] = useState("clean-baseline");

  useEffect(() => {
    if (webhookConfig) {
      setWebhookEnabled(Boolean(webhookConfig.enabled));
      if (webhookConfig.masked_url && !webhookUrl) setWebhookUrl(webhookConfig.masked_url);
    }
  }, [webhookConfig]); // eslint-disable-line react-hooks/exhaustive-deps

  const filtered = useMemo(
    () => rules.filter((r) => ruleProfileFilter === "all" || r.profile === ruleProfileFilter || r.profile === "all"),
    [ruleProfileFilter, rules]
  );

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!pattern.trim()) return;
    try {
      await onAddCustomRule({
        name: name.trim(),
        pattern: pattern.trim(),
        syscall,
        severity,
        profile,
        mitre_tag: mitreTag.trim(),
      });
      setName("");
      setPattern("");
      setMitreTag("");
    } catch (err) {
      onShowToast(`Rule error: ${err.message}`);
    }
  };

  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-5 flex flex-col gap-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <h2 className="display-font m-0 text-[19px] font-bold tracking-[-0.02em]" style={{ color: "var(--text-primary)" }}>
          Policy &amp; Rule Studio
        </h2>
        <span
          className="mono px-2.5 py-1 rounded-full text-[10.5px]"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
        >
          {filtered.filter((r) => r.enabled).length} / {filtered.length} enabled
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[1.55fr_0.9fr] gap-3.5 items-start">
        <section className="surface-panel p-4 flex flex-col gap-3 h-[calc(100vh-195px)] min-h-[440px]">
          <div className="flex gap-1 flex-wrap">
            {PROFILE_FILTERS.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setRuleProfileFilter(p.id)}
                className="h-[25px] px-2.5 rounded text-[11px] font-medium cursor-pointer transition-colors"
                style={{
                  background: ruleProfileFilter === p.id ? "var(--accent-soft)" : "transparent",
                  border: ruleProfileFilter === p.id ? "1px solid var(--accent-border)" : "1px solid transparent",
                  color: ruleProfileFilter === p.id ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="flex-1 min-h-0 overflow-y-auto flex flex-col gap-2 pr-1">
            {filtered.map((r) => {
              const isCrit = r.severity === "CRITICAL";
              const isWarn = r.severity === "WARNING";
              const toggleId = `aegis-rule-toggle-${r.id.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
              return (
                <div
                  key={r.id}
                  className={`grid grid-cols-[minmax(0,1fr)_auto] gap-3 items-center p-3 rounded-lg transition-opacity ${
                    r.enabled ? "opacity-100" : "opacity-55"
                  }`}
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
                >
                  <div className="flex flex-col gap-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-semibold text-[12.5px]" style={{ color: "var(--text-primary)" }}>
                        {r.name}
                      </span>
                      <span
                        className="mono px-1.5 py-0.5 rounded text-[9px] font-bold uppercase"
                        style={{
                          background: isCrit ? "var(--sem-crimson-soft)" : isWarn ? "var(--sem-amber-soft)" : "var(--sem-emerald-soft)",
                          color: isCrit ? "var(--crit-text)" : isWarn ? "var(--warn-text)" : "var(--emerald-text)",
                        }}
                      >
                        {r.severity}
                      </span>
                      {r.rule_type === "stateful" && (
                        <span
                          className="mono px-1.5 py-0.5 rounded text-[9px] font-bold uppercase"
                          style={{ background: "var(--sem-crimson-soft)", border: "1px solid rgba(239,68,68,0.45)", color: "var(--crit-text)" }}
                        >
                          STATEFUL
                        </span>
                      )}
                      {r.custom && (
                        <span
                          className="mono px-1.5 py-0.5 rounded text-[9px] font-bold uppercase"
                          style={{ border: "1px solid var(--accent)", color: "var(--accent)" }}
                        >
                          CUSTOM
                        </span>
                      )}
                    </div>
                    <div className="mono text-[10.5px] truncate" title={r.pattern} style={{ color: "var(--text-secondary)" }}>
                      {r.pattern}
                    </div>
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className="px-1.5 py-0.5 rounded text-[9px] font-semibold uppercase"
                        style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
                      >
                        {r.profile}
                      </span>
                      <span
                        className="mono px-1.5 py-0.5 rounded text-[9px] font-semibold uppercase"
                        style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
                      >
                        {r.syscall}
                      </span>
                      <span
                        className="mono px-1.5 py-0.5 rounded text-[10px] font-semibold"
                        style={{ background: "var(--accent-soft)", border: "1px solid var(--accent-border)", color: "var(--accent)" }}
                      >
                        {r.mitre_tag || "Baseline"}
                      </span>
                    </div>
                  </div>

                  <label htmlFor={toggleId} className="relative inline-block w-9 h-5 cursor-pointer shrink-0">
                    <span className="sr-only">Toggle {r.name}</span>
                    <input
                      id={toggleId}
                      name={toggleId}
                      type="checkbox"
                      checked={Boolean(r.enabled)}
                      onChange={async (e) => {
                        try {
                          await onToggleRule(r.id, e.target.checked);
                        } catch (err) {
                          onShowToast(`Toggle failed: ${err.message}`);
                        }
                      }}
                      className="sr-only"
                    />
                    <span
                      className="block w-full h-full rounded-full transition-colors"
                      style={{
                        background: r.enabled ? "var(--accent-soft)" : "var(--bg-control)",
                        border: `1px solid ${r.enabled ? "var(--accent)" : "var(--hairline-strong)"}`,
                      }}
                    >
                      <span
                        className="absolute top-[3px] left-[3px] w-3.5 h-3.5 rounded-full transition-transform"
                        style={{
                          transform: r.enabled ? "translateX(16px)" : "translateX(0px)",
                          background: r.enabled ? "var(--accent)" : "var(--text-muted)",
                        }}
                      />
                    </span>
                  </label>
                </div>
              );
            })}
          </div>
        </section>

        <aside className="surface-panel p-4 flex flex-col gap-3">
          <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
            Add Custom Watch Rule
          </h3>

          <form onSubmit={handleSubmit} className="flex flex-col gap-3">
            <div className="flex flex-col gap-1">
              <label htmlFor="aegis-rule-name" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                Rule Name (Optional)
              </label>
              <input
                id="aegis-rule-name"
                name="rule_name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Watch Production Secrets"
                className="cmd-input !h-[32px] w-full"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label htmlFor="aegis-rule-pattern" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                Path / Pattern *
              </label>
              <input
                id="aegis-rule-pattern"
                name="rule_pattern"
                type="text"
                required
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                placeholder="e.g. /etc/cron or secret_key.pem"
                className="cmd-input mono !h-[32px] w-full"
              />
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="flex flex-col gap-1">
                <label htmlFor="aegis-rule-syscall" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Syscall Type
                </label>
                <select id="aegis-rule-syscall" name="rule_syscall" value={syscall} onChange={(e) => setSyscall(e.target.value)} className="cmd-input cmd-select mono !h-[32px] w-full">
                  <option value="any">any</option>
                  <option value="openat">openat</option>
                  <option value="execve">execve</option>
                  <option value="tcp_v4_connect">tcp_v4_connect</option>
                  <option value="unlinkat">unlinkat</option>
                  <option value="memfd_create">memfd_create</option>
                  <option value="execveat">execveat</option>
                  <option value="io_uring_submit_req">io_uring_submit_req</option>
                </select>
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="aegis-rule-severity" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Severity
                </label>
                <select id="aegis-rule-severity" name="rule_severity" value={severity} onChange={(e) => setSeverity(e.target.value)} className="cmd-input cmd-select !h-[32px] w-full">
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="WARNING">WARNING</option>
                  <option value="INFO">INFO</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="flex flex-col gap-1">
                <label htmlFor="aegis-rule-profile" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Apply To Profile
                </label>
                <select id="aegis-rule-profile" name="rule_profile" value={profile} onChange={(e) => setProfile(e.target.value)} className="cmd-input cmd-select !h-[32px] w-full">
                  <option value="all">All Profiles</option>
                  <option value="strict">Strict</option>
                  <option value="dev">Dev</option>
                  <option value="ransomware_watch">Ransomware Watch</option>
                </select>
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="aegis-rule-mitre" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  MITRE ATT&amp;CK Tag
                </label>
                <input
                  id="aegis-rule-mitre"
                  name="rule_mitre"
                  type="text"
                  list="mitreSuggestions"
                  value={mitreTag}
                  onChange={(e) => setMitreTag(e.target.value)}
                  placeholder="T1552.001"
                  className="cmd-input mono !h-[32px] w-full"
                />
                <datalist id="mitreSuggestions">
                  <option value="T1552.004 Private Keys" />
                  <option value="T1552.001 Credentials In Files" />
                  <option value="T1003.008 /etc/passwd and /etc/shadow" />
                  <option value="T1486 Data Encrypted for Impact" />
                  <option value="T1059.004 Unix Shell" />
                  <option value="T1071 Application Layer Protocol" />
                  <option value="T1105 Ingress Tool Transfer" />
                </datalist>
              </div>
            </div>

            <button type="submit" className="btn-amber h-[34px] w-full rounded text-[12px] cursor-pointer mt-1">
              Activate Watch Rule
            </button>
          </form>
        </aside>
      </div>

      {/* Bottom Row: Automation & Hardening (Common Region) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
        <section className="surface-panel p-4 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="display-font m-0 text-[14px] font-semibold inline-flex items-center gap-1.5" style={{ color: "var(--text-primary)" }}>
              <Bell className="w-3.5 h-3.5 text-[var(--accent)]" />
              Webhook Alerts (Discord / Slack)
            </h3>
            <label htmlFor="aegis-webhook-enabled" className="inline-flex items-center gap-2 cursor-pointer text-[11px]" style={{ color: "var(--text-secondary)" }}>
              <input
                id="aegis-webhook-enabled"
                name="webhook_enabled"
                type="checkbox"
                checked={webhookEnabled}
                onChange={async (e) => {
                  const next = e.target.checked;
                  setWebhookEnabled(next);
                  await onSaveWebhook({ enabled: next, url: webhookUrl });
                }}
              />
              <span>{webhookEnabled ? "Enabled" : "Disabled"}</span>
            </label>
          </div>

          <div className="flex flex-col gap-1">
            <label htmlFor="aegis-webhook-url" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
              Webhook URL (or set AEGIS_WEBHOOK_URL in .env)
            </label>
            <input
              id="aegis-webhook-url"
              name="webhook_url"
              type="text"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder="https://discord.com/api/webhooks/..."
              className="cmd-input mono !h-[32px] w-full"
            />
          </div>

          <div
            className="mono flex items-center gap-1.5 px-2.5 py-1.5 rounded text-[10px]"
            style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)", color: "var(--text-secondary)" }}
          >
            <Link2 className="w-3 h-3 shrink-0 text-[var(--accent)]" />
            <span className="truncate">
              Deep-Link Base: {webhookConfig?.dashboard_url || "http://127.0.0.1:5050"}
            </span>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={async () => {
                const st = await onSaveWebhook({ url: webhookUrl, enabled: webhookEnabled });
                setWebhookStatus(`Saved (${st?.provider || "none"}, ${st?.enabled ? "enabled" : "disabled"}).`);
              }}
              className="h-[30px] px-3 rounded text-[11.5px] font-semibold cursor-pointer"
              style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-primary)" }}
            >
              Save Config
            </button>
            <button
              type="button"
              disabled={testingHook}
              onClick={async () => {
                setTestingHook(true);
                try {
                  await onSaveWebhook({ url: webhookUrl, enabled: webhookEnabled });
                  const res = await onTestWebhook();
                  setWebhookStatus(res.ok ? `OK — ${res.message} (${res.provider})` : res.message || "Test failed");
                } finally {
                  setTestingHook(false);
                }
              }}
              className="btn-amber inline-flex items-center gap-1.5 h-[30px] px-3 rounded text-[11.5px] cursor-pointer disabled:opacity-50"
            >
              <Send className="w-3 h-3" />
              {testingHook ? "Sending…" : "Send Test Alert"}
            </button>
            {webhookConfig?.stats && (
              <span className="mono text-[10px] ml-auto" style={{ color: "var(--text-muted)" }}>
                sent:{webhookConfig.stats.sent} · limited:{webhookConfig.stats.rate_limited} · err:{webhookConfig.stats.failed}
              </span>
            )}
          </div>

          {webhookStatus && (
            <div className="mono text-[10.5px]" style={{ color: webhookStatus.startsWith("OK") ? "var(--emerald-text)" : "var(--text-secondary)" }}>
              {webhookStatus}
            </div>
          )}
        </section>

        <section className="surface-panel p-4 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Generate Baseline Profile
            </h3>
            {activeBaseline && (
              <span
                className="mono inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[9.5px] font-semibold"
                style={{ background: "var(--sem-emerald-soft)", color: "var(--emerald-text)" }}
              >
                <Check className="w-3 h-3" />
                {activeBaseline.profile_name}
              </span>
            )}
          </div>

          <div className="flex items-end gap-2 flex-wrap">
            <div className="flex flex-col gap-1 flex-1 min-w-[180px]">
              <label htmlFor="aegis-rules-baseline-session" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                Source Clean Session
              </label>
              <select
                id="aegis-rules-baseline-session"
                name="rules_baseline_session"
                value={genSessionSel}
                onChange={(e) => setGenSessionSel(e.target.value)}
                className="cmd-input cmd-select mono w-full"
              >
                <option value="clean-baseline">Clean Calculator (Baseline)</option>
                {(sessionsList || []).map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.id} · {s.risk_level} ({s.event_count})
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              onClick={() => onGenerateBaseline(genSessionSel)}
              className="btn-amber inline-flex items-center gap-1.5 h-[29px] px-3 rounded text-[11.5px] cursor-pointer"
            >
              <ShieldPlus className="w-3.5 h-3.5" />
              Generate
            </button>
          </div>

          {generatedProfile && (
            <div className="flex items-center gap-2 flex-wrap pt-2 border-t" style={{ borderColor: "var(--hairline)" }}>
              <button
                type="button"
                onClick={() => downloadTextFile(`${generatedProfile.profile_name}.yaml`, generatedProfile.baseline_yaml, "text/yaml")}
                className="inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[10.5px] font-semibold cursor-pointer"
                style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-primary)" }}
              >
                <Download className="w-3 h-3" />
                YAML
              </button>
              <button
                type="button"
                onClick={() => downloadTextFile(`${generatedProfile.profile_name}-seccomp.json`, JSON.stringify(generatedProfile.seccomp_json, null, 2), "application/json")}
                className="inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[10.5px] font-semibold cursor-pointer"
                style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-primary)" }}
              >
                <Download className="w-3 h-3" />
                Seccomp JSON
              </button>
              <button
                type="button"
                onClick={() => onApplyBaseline(generatedProfile.baseline_yaml)}
                className="btn-amber inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[10.5px] cursor-pointer"
              >
                <Check className="w-3 h-3" />
                Apply Active
              </button>
            </div>
          )}
        </section>
      </div>

      {/* Canary / Honeypot Tripwires Card */}
      <section className="surface-panel p-4 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2.5 flex-wrap">
            <Flame className="w-4 h-4 text-[var(--accent)]" />
            <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Canary Tripwires
            </h3>
            <span
              className="mono px-2 py-0.5 rounded-full text-[9.5px] font-bold uppercase"
              style={{
                background: canaryStatus?.armed ? "var(--sem-emerald-soft)" : "var(--bg-well)",
                border: `1px solid ${canaryStatus?.armed ? "rgba(16,185,129,0.45)" : "var(--hairline-strong)"}`,
                color: canaryStatus?.armed ? "var(--emerald-text)" : "var(--text-muted)",
              }}
            >
              {canaryStatus?.armed ? "ARMED" : "DISARMED"}
            </span>
            <span
              className="mono tabular-nums px-2 py-0.5 rounded-full text-[10px]"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
            >
              Trips: {canaryStatus?.trip_count ?? 0}
            </span>
          </div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <label htmlFor="aegis-canary-toggle" className="inline-flex items-center gap-2 cursor-pointer text-[11px]" style={{ color: "var(--text-secondary)" }}>
              <input
                id="aegis-canary-toggle"
                name="canary_armed"
                type="checkbox"
                checked={Boolean(canaryStatus?.armed)}
                onChange={(e) => onToggleCanaries?.(e.target.checked)}
              />
              <span>{canaryStatus?.armed ? "Armed" : "Arm decoys"}</span>
            </label>
            <button
              type="button"
              onClick={() => onSimulateCanaryTrip?.("openat")}
              className="btn-amber h-[29px] px-3 rounded text-[11.5px] cursor-pointer active:scale-[0.97] transition-transform duration-150"
            >
              Simulate Canary Trip
            </button>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {(canaryStatus?.files || [
            { id: "ssh_key", label: "Decoy SSH Private Key", canonical_path: "/tmp/.aegis_canary_id_rsa", mitre_open: "T1552.004 Private Keys" },
            { id: "aws_creds", label: "Decoy AWS Credentials", canonical_path: "/tmp/.aegis_canary_aws_creds", mitre_open: "T1552.001 Credentials In Files" },
          ]).map((f) => (
            <div
              key={f.id}
              className="px-3 py-2 rounded-md flex items-center justify-between gap-2 text-[11px]"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
            >
              <div className="min-w-0">
                <div className="font-medium truncate" style={{ color: "var(--text-primary)" }}>{f.label}</div>
                <div className="mono text-[10.5px] truncate" title={f.path || f.canonical_path} style={{ color: "var(--text-secondary)" }}>
                  {f.canonical_path}
                </div>
              </div>
              <span
                className="mono px-1.5 py-0.5 rounded text-[9px] font-semibold shrink-0"
                style={{ background: "var(--accent-soft)", border: "1px solid var(--accent-border)", color: "var(--accent)" }}
              >
                {f.mitre_open?.split(" ")[0] || "T1552"}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
