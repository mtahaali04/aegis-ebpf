/* ==========================================================================
   AEGIS — Autonomous eBPF Guard & Inspection System (v3.1 Client)
   ========================================================================== */

(() => {
  "use strict";

  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const state = {
    theme: localStorage.getItem("xray-theme") || "dark",
    activeTab: "monitor",
    analyticsSubtab: "charts",
    mode: "mock",
    targetMode: "cmd",
    speed: 1,
    activeSessionId: null,
    sessionRunning: false,
    events: [],
    processStates: {},
    selectedPid: null,
    selectedEventId: null,
    userPinnedEvent: false,
    activeFilter: "all",
    activeZoneFilter: null,
    activeStageFilter: null,
    activeNodeFilter: null,
    searchQuery: "",
    replayIndex: null,
    replayTimer: null,
    freezeQueue: [],
    activeFreeze: null,
    socket: null,
    pollTimer: null,
    rules: [],
    ruleProfileFilter: "all",
    sessionsList: [],
    threatFlashTimer: null,
    // Topology hover, zoom & pan
    hoveredNodeId: null,
    topoZoom: 1,
    topoPanX: 0,
    topoPanY: 0,
    topoBaseVB: null,
    topoDrag: null,
    topoDidDrag: false,
    topoEdges: [],
    topoHubId: "hub-ebpf",
  };

  const $ = (id) => document.getElementById(id);
  const el = {
    html: document.documentElement,
    modeBadgeText: $("modeBadgeText"),
    connDot: $("connDot"),
    themeToggle: $("themeToggle"),
    themeToggleLabel: $("themeToggleLabel"),
    scenarioSelect: $("scenarioSelect"),
    runScenarioBtn: $("runScenarioBtn"),
    modeCmdBtn: $("modeCmdBtn"),
    modePidBtn: $("modePidBtn"),
    targetInput: $("targetInput"),
    launchBtn: $("launchBtn"),
    profileSelect: $("profileSelect"),
    sessionSelect: $("sessionSelect"),
    autoFreezeToggle: $("autoFreezeToggle"),
    rulesCountBadge: $("rulesCountBadge"),
    killChainStepper: $("killChainStepper"),
    blastRadiusMap: $("blastRadiusMap"),
    kpiCritical: $("kpiCritical"),
    kpiFiles: $("kpiFiles"),
    kpiProcs: $("kpiProcs"),
    kpiNet: $("kpiNet"),
    riskCard: $("riskCard"),
    riskBadge: $("riskBadge"),
    riskSubtext: $("riskSubtext"),
    visibleEventCount: $("visibleEventCount"),
    activeFilterChip: $("activeFilterChip"),
    searchInput: $("searchInput"),
    eventStream: $("eventStream"),
    feedEmpty: $("feedEmpty"),
    eventInspector: $("eventInspector"),
    selectedPidBadge: $("selectedPidBadge"),
    btnPause: $("btnPause"),
    btnResume: $("btnResume"),
    btnKill: $("btnKill"),
    btnExportHtml: $("btnExportHtml"),
    btnExportJson: $("btnExportJson"),
    treeContainer: $("treeContainer"),
    treeEmpty: $("treeEmpty"),
    processTreeSvg: $("processTreeSvg"),
    topoResetBtn: $("topoResetBtn"),
    pcbInspector: $("pcbInspector"),
    densitySparkline: $("densitySparkline"),
    btnReplayPlay: $("btnReplayPlay"),
    replayIcon: $("replayIcon"),
    timelineReadout: $("timelineReadout"),
    timelineTicks: $("timelineTicks"),
    timelineSlider: $("timelineSlider"),
    liveIndicator: $("liveIndicator"),
    liveIndicatorText: $("liveIndicatorText"),
    btnReturnLive: $("btnReturnLive"),
    rawDrawerToggle: $("rawDrawerToggle"),
    rawKernelDrawer: $("rawKernelDrawer"),
    rawLogOutput: $("rawLogOutput"),
    copyRawLogBtn: $("copyRawLogBtn"),
    // Tab 2
    subtabChartsBtn: $("subtabChartsBtn"),
    subtabDiffBtn: $("subtabDiffBtn"),
    analyticsChartsView: $("analyticsChartsView"),
    analyticsDiffView: $("analyticsDiffView"),
    peakRateBadge: $("peakRateBadge"),
    donutTotalBadge: $("donutTotalBadge"),
    throughputChartSvg: $("throughputChartSvg"),
    donutChartSvg: $("donutChartSvg"),
    donutLegend: $("donutLegend"),
    severityChartSvg: $("severityChartSvg"),
    diffBaselineSelect: $("diffBaselineSelect"),
    diffTargetSelect: $("diffTargetSelect"),
    compareSessionsBtn: $("compareSessionsBtn"),
    quickDiffBtn: $("quickDiffBtn"),
    diffDeltaBadges: $("diffDeltaBadges"),
    diffBaseTitle: $("diffBaseTitle"),
    diffBaseRisk: $("diffBaseRisk"),
    diffBaselineList: $("diffBaselineList"),
    diffTargetTitle: $("diffTargetTitle"),
    diffTargetRisk: $("diffTargetRisk"),
    diffTargetList: $("diffTargetList"),
    // Tab 3
    ruleStudioSummary: $("ruleStudioSummary"),
    rulesListContainer: $("rulesListContainer"),
    customRuleForm: $("customRuleForm"),
    ruleNameInput: $("ruleNameInput"),
    rulePatternInput: $("rulePatternInput"),
    ruleSyscallSelect: $("ruleSyscallSelect"),
    ruleSeveritySelect: $("ruleSeveritySelect"),
    ruleProfileSelect: $("ruleProfileSelect"),
    ruleMitreInput: $("ruleMitreInput"),
    // Tab 4
    kernEventsProcessed: $("kernEventsProcessed"),
    kernBufferUtil: $("kernBufferUtil"),
    kernBufferFill: $("kernBufferFill"),
    kernBufferRate: $("kernBufferRate"),
    kernDropped: $("kernDropped"),
    kernTrackedCount: $("kernTrackedCount"),
    kernHostOs: $("kernHostOs"),
    kernBufferType: $("kernBufferType"),
    kernScratchMeta: $("kernScratchMeta"),
    kernelHooksBody: $("kernelHooksBody"),
    trackedPidsBody: $("trackedPidsBody"),
    // Modal & Toast
    freezeModal: $("freezeModal"),
    freezeProcess: $("freezeProcess"),
    freezeSyscall: $("freezeSyscall"),
    freezeRule: $("freezeRule"),
    freezeMitre: $("freezeMitre"),
    freezeTarget: $("freezeTarget"),
    freezeReason: $("freezeReason"),
    freezeKillBtn: $("freezeKillBtn"),
    freezeResumeBtn: $("freezeResumeBtn"),
    toast: $("toast"),
  };

  let toastTimer = null;
  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.add("hidden"), 2800);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTime(iso) {
    if (!iso) return "00:00:00.000";
    if (iso.length >= 23 && iso.includes("T")) return iso.slice(11, 23);
    return iso;
  }

  // ── Dynamic Threat Atmosphere (Top Edge Laser & Critical Pulse) ───────
  function triggerHeroThreatPulse() {
    document.body.classList.add("critical-flash");
    clearTimeout(state.threatFlashTimer);
    state.threatFlashTimer = setTimeout(() => {
      document.body.classList.remove("critical-flash");
    }, 1200);
  }

  // ── Theme, Tabs & Speed ───────────────────────────────────────────────
  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    el.html.setAttribute("data-theme", state.theme);
    el.themeToggleLabel.textContent = state.theme === "dark" ? "Light" : "Dark";
    localStorage.setItem("xray-theme", state.theme);
    const displayed = getDisplayedEvents();
    renderTopology(displayed);
    renderAnalytics(displayed);
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isAct = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
    });
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `tab-${tabName}`);
    });
    if (tabName === "analytics") {
      if (state.analyticsSubtab === "charts") renderAnalytics(getDisplayedEvents());
      else runQuickDiff();
    }
    if (tabName === "rules") refreshRules();
    if (tabName === "kernel") refreshKernelStatus();
  }

  function switchAnalyticsSubtab(sub) {
    state.analyticsSubtab = sub;
    el.subtabChartsBtn.classList.toggle("active", sub === "charts");
    el.subtabDiffBtn.classList.toggle("active", sub === "diff");
    el.analyticsChartsView.classList.toggle("hidden", sub !== "charts");
    el.analyticsDiffView.classList.toggle("hidden", sub !== "diff");
    if (sub === "diff") runQuickDiff();
    else renderAnalytics(getDisplayedEvents());
  }

  async function setPlaybackSpeed(newSpeed) {
    state.speed = Number(newSpeed) || 1;
    document.querySelectorAll(".speed-btn").forEach((b) => {
      b.classList.toggle("active", Number(b.getAttribute("data-speed")) === state.speed);
    });
    if (state.activeSessionId && state.sessionRunning) {
      try {
        await fetchJson(`/api/session/${encodeURIComponent(state.activeSessionId)}/speed`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ speed: state.speed }),
        });
      } catch {
        // ignore if already ended
      }
    }
    if (state.replayTimer) {
      stopReplayTimer();
      toggleReplay();
    }
    showToast(`Playback speed set to ${state.speed}x`);
  }

  // ── Core Telemetry Computations ───────────────────────────────────────
  function getDisplayedEvents() {
    if (state.replayIndex === null) return state.events;
    return state.events.slice(0, state.replayIndex);
  }

  function eventMatchesStage(evt, stage, allEvents) {
    const s = Number(stage);
    if (s === 1) return evt.syscall === "execve" || (allEvents && allEvents.length > 0 && evt.id === allEvents[0].id);
    if (s === 2) return evt.category === "file" && (evt.severity === "WARNING" || evt.severity === "CRITICAL");
    if (s === 3) return evt.syscall === "execve";
    if (s === 4) return evt.category === "network" || (evt.category === "delete" && evt.severity === "CRITICAL");
    return true;
  }

  function eventResourceId(evt) {
    const tgt = String(evt.target || "");
    if (!tgt) return null;
    if (evt.category === "network") return `r-net-${Number(evt.pid)}-${tgt}`;
    if (evt.category === "file" || evt.category === "delete") return `r-file-${Number(evt.pid)}-${parentDirOf(tgt)}`;
    return null;
  }

  function matchesFilter(evt, allEvents = null) {
    const f = state.activeFilter;
    if (f === "files" && evt.category !== "file" && evt.category !== "delete") return false;
    if (f === "processes" && evt.category !== "process") return false;
    if (f === "network" && evt.category !== "network") return false;
    if (f === "alerts" && evt.severity !== "WARNING" && evt.severity !== "CRITICAL") return false;

    if (state.activeZoneFilter) {
      const tgt = String(evt.target || "").toLowerCase();
      if (!tgt.includes(state.activeZoneFilter.toLowerCase())) return false;
    }

    if (state.activeStageFilter !== null) {
      if (!eventMatchesStage(evt, state.activeStageFilter, allEvents || getDisplayedEvents())) return false;
    }

    if (state.activeNodeFilter) {
      const nf = state.activeNodeFilter;
      if (nf.type === "pid") {
        if (Number(evt.pid) !== nf.pid) return false;
      } else if (nf.type === "resource") {
        if (nf.fromPid != null && Number(evt.pid) !== nf.fromPid) return false;
        const tgt = String(evt.target || "");
        if (nf.kind === "net") {
          if (evt.category !== "network" || tgt !== nf.label) return false;
        } else if (nf.isBurst) {
          if (evt.category !== "file" && evt.category !== "delete") return false;
          if (parentDirOf(tgt) !== nf.dir) return false;
        } else {
          if (tgt !== nf.label) return false;
        }
      }
    }

    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      const hay = `${evt.pid} ${evt.comm} ${evt.syscall} ${evt.target} ${evt.reason} ${evt.rule_matched} ${evt.mitre_tag || ""} ${evt.severity}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function renderActiveFilterChip() {
    const chip = el.activeFilterChip;
    if (!chip) return;
    const parts = [];
    if (state.activeStageFilter !== null) {
      const names = { 1: "01 Execution", 2: "02 Recon", 3: "03 Subprocess", 4: "04 Impact" };
      parts.push(`Stage ${names[state.activeStageFilter] || state.activeStageFilter}`);
    }
    if (state.activeZoneFilter) parts.push(`Zone ${state.activeZoneFilter}`);
    if (state.activeNodeFilter) {
      if (state.activeNodeFilter.type === "pid") parts.push(`PID ${state.activeNodeFilter.pid}`);
      else {
        const lbl = state.activeNodeFilter.label || "";
        parts.push(lbl.length > 20 ? `Node …${lbl.slice(-18)}` : `Node ${lbl}`);
      }
    }
    if (!parts.length) {
      chip.classList.add("hidden");
      chip.textContent = "";
      return;
    }
    chip.textContent = `${parts.join(" · ")} ×`;
    chip.classList.remove("hidden");
  }

  function syncFilterUI() {
    document.querySelectorAll(".pill-btn[data-filter]").forEach((p) => {
      p.classList.toggle("active", p.getAttribute("data-filter") === state.activeFilter);
    });
    document.querySelectorAll(".kpi-item[data-kpi-filter]").forEach((k) => {
      k.classList.toggle("kpi-active", k.getAttribute("data-kpi-filter") === state.activeFilter);
    });
    el.killChainStepper.querySelectorAll(".kc-stage").forEach((st) => {
      st.classList.toggle("stage-selected", Number(st.getAttribute("data-stage")) === state.activeStageFilter);
    });
    el.blastRadiusMap.querySelectorAll(".br-zone").forEach((btn) => {
      btn.classList.toggle("active-filter", btn.getAttribute("data-zone") === state.activeZoneFilter);
    });
    renderActiveFilterChip();
  }

  function selectBestEvent(events) {
    if (!events || !events.length) return null;
    for (let i = events.length - 1; i >= 0; i -= 1) {
      if (events[i].severity === "CRITICAL") return events[i];
    }
    for (let i = events.length - 1; i >= 0; i -= 1) {
      if (events[i].severity === "WARNING") return events[i];
    }
    return events[events.length - 1];
  }

  function autoSelectForensicEvent(events, { force = false, pin = false } = {}) {
    if (!events || !events.length) {
      if (force) {
        state.selectedEventId = null;
        renderInspector(null);
      }
      return null;
    }
    if (!force && state.userPinnedEvent && state.selectedEventId !== null) {
      const existing = events.find((e) => e.id === state.selectedEventId);
      if (existing) {
        renderInspector(existing);
        return existing;
      }
    }
    const chosen = selectBestEvent(events);
    if (!chosen) return null;
    state.selectedEventId = chosen.id;
    if (pin) state.userPinnedEvent = true;
    const prevPid = state.selectedPid;
    state.selectedPid = chosen.pid;
    renderInspector(chosen);
    if (chosen.pid && chosen.pid !== prevPid) fetchProcessInternals(chosen.pid);
    return chosen;
  }

  function scrollToEventRow(eventId) {
    if (eventId == null) return;
    requestAnimationFrame(() => {
      const row = el.eventStream.querySelector(`.event-row[data-event-id="${eventId}"]`);
      if (row) row.scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
  }

  function computeSummary(events) {
    let critical = 0, warnings = 0, files = 0, procs = 0, net = 0;
    for (const e of events) {
      if (e.severity === "CRITICAL") critical += 1;
      else if (e.severity === "WARNING") warnings += 1;
      if (e.category === "file" || e.category === "delete") files += 1;
      if (e.syscall === "execve") procs += 1;
      if (e.category === "network") net += 1;
    }
    const risk = critical > 0 ? "MALICIOUS" : warnings > 0 ? "SUSPICIOUS" : "SAFE";
    return { critical, warnings, files, procs, net, risk };
  }

  function buildExecutionChain(pid, events) {
    const map = new Map();
    for (const e of events) {
      const p = Number(e.pid);
      if (!map.has(p)) map.set(p, { pid: p, ppid: Number(e.ppid), comm: e.comm || `pid-${p}` });
      else if (e.comm) map.get(p).comm = e.comm;
    }
    const chain = [], seen = new Set();
    let cur = Number(pid);
    while (cur && !seen.has(cur) && chain.length < 6) {
      seen.add(cur);
      const info = map.get(cur);
      if (info) { chain.unshift(`${info.pid} (${info.comm})`); cur = info.ppid; }
      else { chain.unshift(`${cur} (host)`); break; }
    }
    return chain.join(" → ");
  }

  function renderAll() {
    const displayed = getDisplayedEvents();
    renderKillChain(displayed);
    renderKPIs(displayed);
    renderBlastRadius(displayed);
    syncFilterUI();
    renderEventFeed(displayed);
    renderTopology(displayed);
    renderDensitySparkline();
    renderTimeline();
    renderRawKernelLog(displayed);
    updateControlButtons();
    if (state.activeTab === "analytics" && state.analyticsSubtab === "charts") {
      renderAnalytics(displayed);
    }
  }

  function renderKillChain(events) {
    const s1 = events.length > 0;
    const s2 = events.some((e) => e.category === "file" && (e.severity === "WARNING" || e.severity === "CRITICAL"));
    const s3 = events.some((e) => e.syscall === "execve");
    const s4 = events.some((e) => e.category === "network" || (e.category === "delete" && e.severity === "CRITICAL"));
    const activeMap = { 1: s1, 2: s2, 3: s3, 4: s4 };
    el.killChainStepper.querySelectorAll(".kc-stage").forEach((stage) => {
      const idx = Number(stage.getAttribute("data-stage"));
      stage.classList.toggle("active", Boolean(activeMap[idx]));
    });
  }

  function renderBlastRadius(events) {
    const zones = ["/usr/lib", "/tmp", ".ssh", "/etc", "/app"];
    zones.forEach((zone) => {
      const hits = events.filter((e) => String(e.target || "").toLowerCase().includes(zone.toLowerCase()));
      const hasCrit = hits.some((e) => e.severity === "CRITICAL");
      const hasWarn = hits.some((e) => e.severity === "WARNING");
      const btn = el.blastRadiusMap.querySelector(`.br-zone[data-zone="${zone}"]`);
      const countEl = el.blastRadiusMap.querySelector(`[data-zone-count="${zone}"]`);
      if (countEl) countEl.textContent = String(hits.length);
      if (btn) {
        btn.classList.toggle("touched-crit", hasCrit);
        btn.classList.toggle("touched-warn", !hasCrit && hasWarn);
        btn.classList.toggle("active-filter", state.activeZoneFilter === zone);
      }
    });
  }

  function renderKPIs(events) {
    const s = computeSummary(events);
    el.kpiCritical.textContent = String(s.critical);
    el.kpiFiles.textContent = String(s.files);
    el.kpiProcs.textContent = String(s.procs);
    el.kpiNet.textContent = String(s.net);
    el.riskCard.setAttribute("data-risk", s.risk);
    el.riskBadge.textContent = s.risk;
    document.body.classList.toggle("threat-malicious", s.risk === "MALICIOUS");
    el.riskSubtext.textContent =
      events.length === 0 ? "Awaiting live telemetry" :
      s.risk === "MALICIOUS" ? `${s.critical} critical, ${s.warnings} warning` :
      s.risk === "SUSPICIOUS" ? `${s.warnings} warning event${s.warnings === 1 ? "" : "s"}` :
      `${events.length} benign event${events.length === 1 ? "" : "s"}`;
  }

  function renderEventFeed(events) {
    const filtered = events.filter((evt) => matchesFilter(evt, events));
    el.visibleEventCount.textContent = `${filtered.length} / ${events.length}`;
    if (!events.length) {
      el.eventStream.innerHTML = "";
      el.eventStream.appendChild(el.feedEmpty);
      el.feedEmpty.classList.remove("hidden");
      return;
    }
    el.feedEmpty.classList.add("hidden");
    if (!filtered.length) {
      el.eventStream.innerHTML = `<div class="empty-state"><h3>No matching events</h3><p>Clear your search, category pill, stage, zone, or topology node filter.</p></div>`;
      return;
    }
    const wasAtBottom = el.eventStream.scrollHeight - el.eventStream.scrollTop - el.eventStream.clientHeight < 60;
    el.eventStream.innerHTML = filtered
      .map((evt) => {
        const sev = (evt.severity || "INFO").toLowerCase();
        const cat = (evt.category || "file").toLowerCase();
        const sel = evt.id === state.selectedEventId ? "selected" : "";
        return `
          <div class="event-row sev-${sev} ${sel}" data-event-id="${evt.id}" role="button" tabindex="0">
            <span class="mono cell-muted">${escapeHtml(formatTime(evt.timestamp))}</span>
            <span><span class="badge badge-${sev}">${escapeHtml(evt.severity)}</span></span>
            <span><span class="badge badge-${cat}">${escapeHtml(cat)}</span></span>
            <span class="mono cell-truncate" title="PID ${evt.pid} (${escapeHtml(evt.comm)})">${evt.pid} ${escapeHtml(evt.comm)}</span>
            <span class="mono cell-syscall cell-truncate">${escapeHtml(evt.syscall)}</span>
            <span class="mono cell-target cell-truncate" title="${escapeHtml(evt.target || "")}">${escapeHtml(evt.target || "")}</span>
          </div>`;
      })
      .join("");
    el.eventStream.querySelectorAll(".event-row").forEach((row) => {
      row.addEventListener("click", () => {
        const id = Number(row.getAttribute("data-event-id"));
        state.selectedEventId = id;
        state.userPinnedEvent = true;
        const evt = state.events.find((e) => e.id === id);
        if (evt) {
          state.selectedPid = evt.pid;
          renderInspector(evt);
          fetchProcessInternals(evt.pid);
        }
        renderEventFeed(getDisplayedEvents());
        updateTopologyHighlight();
        updateControlButtons();
      });
    });
    if (wasAtBottom && state.replayIndex === null && state.sessionRunning && !state.userPinnedEvent) {
      el.eventStream.scrollTop = el.eventStream.scrollHeight;
    }
  }

  function renderInspector(evt) {
    if (!evt) {
      el.eventInspector.innerHTML = `
        <div class="forensics-empty">
          <span class="eyebrow small">Event Forensics Inspector</span>
          <span>Click any event row above to inspect raw syscall arguments, MITRE ATT&amp;CK mapping, matched rule, and execution chain.</span>
        </div>`;
      return;
    }
    const rawCall = evt.raw_call || `${evt.syscall}("${evt.target || ""}")`;
    const mitre = evt.mitre_tag
      ? `<span class="mitre-pill">${escapeHtml(evt.mitre_tag)}</span>`
      : `<span class="mitre-pill muted-pill">Baseline Telemetry</span>`;
    el.eventInspector.innerHTML = `
      <div class="forensics-call">${escapeHtml(rawCall)}</div>
      <div class="forensics-grid">
        <div class="forensics-item"><span class="forensics-k">Rule</span><span class="forensics-v mono">${escapeHtml(evt.rule_matched || "baseline")}</span><span class="profile-chip">${escapeHtml(evt.policy_profile || el.profileSelect.value)}</span></div>
        <div class="forensics-item"><span class="forensics-k">MITRE ATT&amp;CK</span>${mitre}</div>
        <div class="forensics-item full"><span class="forensics-k">Exec Chain</span><span class="exec-chain">${escapeHtml(buildExecutionChain(evt.pid, state.events))}</span></div>
        <div class="forensics-item full"><span class="forensics-k">Assessment</span><span class="forensics-v">${escapeHtml(evt.reason || "—")} · <span class="mono">${escapeHtml(evt.risk_score ?? 0)}/100</span></span></div>
      </div>`;
  }

  // ══════════════════════════════════════════════════════════════════════
  // SIGNATURE VISUAL #2: Functional Live System Topology
  //   - Dynamic auto-fit viewBox (zero clipping, zero scrollbars)
  //   - Smart directory file-burst aggregation (e.g. /tmp/xray_ransom_sandbox/* · 22 files)
  //   - Non-overlapping FROZEN / BLOCKED containment barrier badges
  // ══════════════════════════════════════════════════════════════════════
  function parentDirOf(filePath) {
    const clean = String(filePath || "").replace(/\\/g, "/");
    const idx = clean.lastIndexOf("/");
    return idx > 0 ? clean.slice(0, idx) : clean;
  }

  function cubicPoint(x1, y1, cx1, cy1, cx2, cy2, x2, y2, t) {
    const u = 1 - t;
    return {
      x: u * u * u * x1 + 3 * u * u * t * cx1 + 3 * u * t * t * cx2 + t * t * t * x2,
      y: u * u * u * y1 + 3 * u * u * t * cy1 + 3 * u * t * t * cy2 + t * t * t * y2,
    };
  }

  function applyTopoViewBox() {
    const base = state.topoBaseVB;
    if (!base) return;
    const w = base.w / state.topoZoom;
    const h = base.h / state.topoZoom;
    const x = base.x + (base.w - w) / 2 + state.topoPanX;
    const y = base.y + (base.h - h) / 2 + state.topoPanY;
    el.processTreeSvg.setAttribute("viewBox", `${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}`);
    const modified = Math.abs(state.topoZoom - 1) > 0.01 || Math.abs(state.topoPanX) > 1 || Math.abs(state.topoPanY) > 1;
    if (el.topoResetBtn) el.topoResetBtn.classList.toggle("hidden", !modified);
  }

  function resetTopoView() {
    state.topoZoom = 1;
    state.topoPanX = 0;
    state.topoPanY = 0;
    applyTopoViewBox();
  }

  function computeSpotlightSet() {
    const edges = state.topoEdges || [];
    const hubId = state.topoHubId || "hub-ebpf";
    const nodes = new Set();
    const edgeIndices = new Set();
    const focusNodes = new Set();

    // Priority 1: hovered node
    if (state.hoveredNodeId) {
      const target = state.hoveredNodeId;
      nodes.add(target);
      focusNodes.add(target);
      edges.forEach((ed, idx) => {
        if (ed.from === target || ed.to === target) {
          nodes.add(ed.from);
          nodes.add(ed.to);
          edgeIndices.add(idx);
        }
      });
      if (nodes.has(hubId)) nodes.add(hubId);
      return { active: true, nodes, edgeIndices, focusNodes };
    }

    // Priority 2: user-pinned event (row click, stage click, or timeline scrub)
    if (state.userPinnedEvent && state.selectedEventId !== null) {
      const evt = getDisplayedEvents().find((e) => e.id === state.selectedEventId);
      if (evt) {
        const procId = `p-${Number(evt.pid)}`;
        const resId = eventResourceId(evt);
        nodes.add(procId);
        focusNodes.add(procId);
        let matchedRes = false;
        edges.forEach((ed, idx) => {
          if (resId && ed.from === procId && ed.to === resId) {
            nodes.add(ed.to);
            focusNodes.add(ed.to);
            edgeIndices.add(idx);
            matchedRes = true;
          }
        });
        // Always include incoming hub/parent edge to source process
        edges.forEach((ed, idx) => {
          if (ed.to === procId) {
            nodes.add(ed.from);
            edgeIndices.add(idx);
          }
        });
        if (!matchedRes && nodes.size === 1) {
          nodes.add(hubId);
        }
        return { active: true, nodes, edgeIndices, focusNodes };
      }
    }

    // Priority 3: active node filter (click on process or resource node)
    if (state.activeNodeFilter) {
      const nf = state.activeNodeFilter;
      const targetId = nf.type === "pid" ? `p-${nf.pid}` : nf.id;
      if (targetId) {
        nodes.add(targetId);
        focusNodes.add(targetId);
        edges.forEach((ed, idx) => {
          if (ed.from === targetId || ed.to === targetId) {
            nodes.add(ed.from);
            nodes.add(ed.to);
            edgeIndices.add(idx);
          }
        });
        return { active: true, nodes, edgeIndices, focusNodes };
      }
    }

    return { active: false, nodes, edgeIndices, focusNodes };
  }

  function updateTopologyHighlight() {
    const svg = el.processTreeSvg;
    if (!svg) return;
    const spot = computeSpotlightSet();

    svg.querySelectorAll(".topo-node").forEach((g) => {
      const nid = g.getAttribute("data-node-id");
      const pidAttr = g.getAttribute("data-pid");
      const isSelected = pidAttr ? Number(pidAttr) === state.selectedPid && state.userPinnedEvent : false;
      g.classList.toggle("selected", isSelected);
      g.classList.toggle("spotlight", spot.active && spot.focusNodes.has(nid));
      g.classList.toggle("dimmed", spot.active && !spot.nodes.has(nid));
    });

    svg.querySelectorAll(".topo-edge, .topo-edge-pulse, .barrier-badge").forEach((node) => {
      const idx = Number(node.getAttribute("data-edge-idx"));
      node.classList.toggle("dimmed", spot.active && !spot.edgeIndices.has(idx));
    });
  }

  function renderTopology(events) {
    const svg = el.processTreeSvg;
    if (!events.length) {
      el.treeEmpty.classList.remove("hidden");
      svg.innerHTML = "";
      state.topoEdges = [];
      state.topoBaseVB = null;
      if (el.topoResetBtn) el.topoResetBtn.classList.add("hidden");
      return;
    }
    el.treeEmpty.classList.add("hidden");

    const procMap = new Map();
    const fileGroups = new Map();
    const netNodes = new Map();

    for (const evt of events) {
      const pid = Number(evt.pid);
      if (!procMap.has(pid)) {
        procMap.set(pid, {
          id: `p-${pid}`, pid, ppid: Number(evt.ppid), comm: evt.comm || `pid-${pid}`,
          count: 0, maxSeverity: "INFO",
        });
      }
      const p = procMap.get(pid);
      p.count += 1;
      if (evt.comm) p.comm = evt.comm;
      if (evt.severity === "CRITICAL") p.maxSeverity = "CRITICAL";
      else if (evt.severity === "WARNING" && p.maxSeverity === "INFO") p.maxSeverity = "WARNING";

      const tgt = String(evt.target || "");
      if (!tgt) continue;
      if (evt.category === "network") {
        const nk = `${pid}|${tgt}`;
        if (!netNodes.has(nk)) {
          netNodes.set(nk, { pid, label: tgt, maxSeverity: evt.severity || "WARNING" });
        } else if (evt.severity === "CRITICAL") {
          netNodes.get(nk).maxSeverity = "CRITICAL";
        }
      } else if (evt.category === "file" || evt.category === "delete") {
        const dir = parentDirOf(tgt);
        const gk = `${pid}|${dir}`;
        if (!fileGroups.has(gk)) {
          fileGroups.set(gk, { pid, dir, files: new Set(), count: 0, maxSeverity: "INFO", singlePath: tgt });
        }
        const g = fileGroups.get(gk);
        g.files.add(tgt);
        g.count += 1;
        if (evt.severity === "CRITICAL") g.maxSeverity = "CRITICAL";
        else if (evt.severity === "WARNING" && g.maxSeverity === "INFO") g.maxSeverity = "WARNING";
      }
    }

    const resources = [];
    for (const g of fileGroups.values()) {
      const isBurst = g.files.size >= 2;
      if (!isBurst && g.maxSeverity === "INFO") continue;
      const label = isBurst ? `${g.dir}/*` : g.singlePath;
      resources.push({
        id: `r-file-${g.pid}-${g.dir}`,
        kind: "file",
        label,
        dir: g.dir,
        isBurst,
        badgeCount: isBurst ? `${g.files.size} files` : null,
        tooltip: isBurst ? `${g.dir}/* (${g.files.size} unique files, ${g.count} syscalls)` : g.singlePath,
        severity: g.maxSeverity,
        fromPid: g.pid,
      });
    }
    for (const n of netNodes.values()) {
      resources.push({
        id: `r-net-${n.pid}-${n.label}`,
        kind: "net",
        label: n.label,
        dir: "",
        isBurst: false,
        badgeCount: null,
        tooltip: `Outbound TCP: ${n.label}`,
        severity: n.maxSeverity,
        fromPid: n.pid,
      });
    }
    resources.sort((a, b) => {
      const rank = { CRITICAL: 2, WARNING: 1, INFO: 0 };
      return (rank[b.severity] || 0) - (rank[a.severity] || 0);
    });
    const visibleResources = resources.slice(0, 6);

    const procs = Array.from(procMap.values());
    const hubId = "hub-ebpf";

    const edges = [];
    for (const p of procs) {
      if (procMap.has(p.ppid) && p.ppid !== p.pid) {
        edges.push({ from: `p-${p.ppid}`, to: p.id, pid: p.pid, sev: p.maxSeverity, kind: "proc" });
      } else {
        edges.push({ from: hubId, to: p.id, pid: p.pid, sev: p.maxSeverity, kind: "hub" });
      }
    }
    for (const r of visibleResources) {
      edges.push({ from: `p-${r.fromPid}`, to: r.id, pid: r.fromPid, sev: r.severity, kind: r.kind });
    }

    const hubW = 128, hubH = 64;
    const procW = 200, procH = 66;
    const resW = 216, resH = 44;
    const colGap = 76;
    const hasRes = visibleResources.length > 0;
    const hubX = 0;
    const procX = hubX + hubW + colGap;
    const resX = procX + procW + colGap;
    const totalRows = Math.max(procs.length, visibleResources.length, 2);
    const canvasH = Math.max(260, totalRows * 82);

    const coords = new Map();
    coords.set(hubId, { x: hubX, y: canvasH / 2 - hubH / 2, w: hubW, h: hubH });
    procs.forEach((p, i) => {
      const slot = canvasH / Math.max(1, procs.length);
      coords.set(p.id, { x: procX, y: i * slot + (slot - procH) / 2, w: procW, h: procH });
    });
    visibleResources.forEach((r, i) => {
      const slot = canvasH / Math.max(1, visibleResources.length);
      coords.set(r.id, { x: resX, y: i * slot + (slot - resH) / 2, w: resW, h: resH });
    });

    const styles = getComputedStyle(el.html);
    const textPrimary = styles.getPropertyValue("--text-primary").trim();
    const textMuted = styles.getPropertyValue("--text-muted").trim();
    const divider = styles.getPropertyValue("--hairline-strong").trim();
    const isDark = state.theme === "dark";
    state.topoEdges = edges;
    state.topoHubId = hubId;

    let edgeMarkup = `
      <defs>
        <linearGradient id="glassNodeDark" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="rgba(24,24,27,0.92)" />
          <stop offset="100%" stop-color="rgba(14,14,17,0.96)" />
        </linearGradient>
        <linearGradient id="glassHubDark" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="rgba(34,26,18,0.94)" />
          <stop offset="100%" stop-color="rgba(14,14,17,0.98)" />
        </linearGradient>
        <linearGradient id="glassNodeLight" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="rgba(255,255,255,0.98)" />
          <stop offset="100%" stop-color="rgba(244,244,246,0.96)" />
        </linearGradient>
        <filter id="glowAmber" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="2.5" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        <filter id="glowCrimson" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="2.8" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        <filter id="glowEmerald" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="2.2" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        <filter id="nodeGlowAmber" x="-30%" y="-40%" width="160%" height="180%">
          <feDropShadow dx="0" dy="0" stdDeviation="6" flood-color="#F59E0B" flood-opacity="0.28" />
        </filter>
        <filter id="nodeGlowEmerald" x="-30%" y="-40%" width="160%" height="180%">
          <feDropShadow dx="0" dy="0" stdDeviation="5" flood-color="#10B981" flood-opacity="0.22" />
        </filter>
        <filter id="nodeGlowCrimson" x="-30%" y="-40%" width="160%" height="180%">
          <feDropShadow dx="0" dy="0" stdDeviation="6" flood-color="#EF4444" flood-opacity="0.32" />
        </filter>
      </defs>`;
    const placedBadges = [];
    edges.forEach((ed, idx) => {
      const a = coords.get(ed.from), b = coords.get(ed.to);
      if (!a || !b) return;
      const x1 = a.x + a.w, y1 = a.y + a.h / 2;
      const x2 = b.x, y2 = b.y + b.h / 2;
      const midX = (x1 + x2) / 2;
      const pathId = `te-${idx}`;
      const pState = (state.processStates[ed.pid] || "running").toLowerCase();
      const isFrozen = pState === "paused" || pState === "killed";
      const stroke = isFrozen
        ? (pState === "killed" ? "#EF4444" : "#F59E0B")
        : ed.sev === "CRITICAL" ? "#EF4444"
        : ed.kind === "net" ? "#F59E0B"
        : ed.kind === "file" ? "#38BDF8"
        : "#10B981";
      const glowId = isFrozen
        ? (pState === "killed" ? "glowCrimson" : "glowAmber")
        : ed.sev === "CRITICAL" ? "glowCrimson"
        : ed.kind === "net" ? "glowAmber"
        : "glowEmerald";
      const d = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;

      // Subtle base connector track
      edgeMarkup += `<path id="${pathId}" data-edge-idx="${idx}" data-edge-from="${ed.from}" data-edge-to="${ed.to}" class="topo-edge ${isFrozen ? "frozen" : ""}" d="${d}" fill="none" stroke="${stroke}" stroke-opacity="${isFrozen ? 0.55 : 0.34}" stroke-width="${ed.sev === "CRITICAL" ? 1.8 : 1.35}" />`;

      // Smooth CSS-animated light-pulse overlay + glowing orb for active edges
      if (!isFrozen && !reducedMotion) {
        edgeMarkup += `<path data-edge-idx="${idx}" class="topo-edge-pulse" d="${d}" fill="none" stroke="${stroke}" stroke-opacity="0.92" stroke-width="${ed.sev === "CRITICAL" ? 2.1 : 1.7}" stroke-linecap="round" style="animation-duration:${(1.35 / state.speed).toFixed(2)}s" />`;
        edgeMarkup += `<circle data-edge-idx="${idx}" class="topo-edge-pulse" r="2.8" fill="${stroke}" filter="url(#${glowId})"><animateMotion dur="${(1.7 / state.speed).toFixed(2)}s" repeatCount="indefinite"><mpath href="#${pathId}"/></animateMotion></circle>`;
      }

      // Centered BLOCKED / FROZEN pill badge with opaque backdrop (zero line/text collision)
      if (isFrozen && ed.from.startsWith("p-")) {
        const candidates = [0.5, 0.68, 0.32, 0.78, 0.22];
        let pt = cubicPoint(x1, y1, midX, y1, midX, y2, x2, y2, 0.5);
        for (const t of candidates) {
          const cand = cubicPoint(x1, y1, midX, y1, midX, y2, x2, y2, t);
          if (!placedBadges.some((pb) => Math.abs(pb.x - cand.x) < 76 && Math.abs(pb.y - cand.y) < 24)) {
            pt = cand;
            break;
          }
        }
        placedBadges.push(pt);
        const bCol = pState === "killed" ? "#EF4444" : "#F59E0B";
        const pillBg = isDark ? "#09090B" : "#FFFFFF";
        const label = pState === "killed" ? "BLOCKED" : "FROZEN";
        edgeMarkup += `<g class="barrier-badge" data-edge-idx="${idx}">`;
        edgeMarkup += `<rect x="${(pt.x - 36).toFixed(1)}" y="${(pt.y - 10).toFixed(1)}" width="72" height="20" rx="10" fill="${pillBg}" stroke="${bCol}" stroke-width="1.25" />`;
        edgeMarkup += `<circle cx="${(pt.x - 24).toFixed(1)}" cy="${pt.y.toFixed(1)}" r="2.6" fill="${bCol}" />`;
        edgeMarkup += `<text x="${(pt.x + 5).toFixed(1)}" y="${(pt.y + 3).toFixed(1)}" text-anchor="middle" fill="${bCol}" font-family="JetBrains Mono, monospace" font-size="8" font-weight="700" letter-spacing="0.06em">${label}</text>`;
        edgeMarkup += `</g>`;
      }
    });

    const hc = coords.get(hubId);
    const glassFill = isDark ? "url(#glassNodeDark)" : "url(#glassNodeLight)";
    const hubFill = isDark ? "url(#glassHubDark)" : "url(#glassNodeLight)";
    const hubStroke = isDark ? "#F59E0B" : "#D97706";
    const hubTitleCol = isDark ? "#F4F4F5" : "#09090B";
    const hubSubCol = isDark ? "#A1A1AA" : "#52525B";
    const hubSheen = isDark ? "rgba(255,255,255,0.22)" : "rgba(255,255,255,0.9)";
    let nodeMarkup = `
      <g class="topo-node" data-node-id="${hubId}" transform="translate(${hc.x}, ${hc.y})" filter="url(#nodeGlowAmber)">
        <title>Click to open eBPF Kernel Inspector</title>
        <rect class="node-box" width="${hc.w}" height="${hc.h}" rx="9" fill="${hubFill}" stroke="${hubStroke}" stroke-width="1.35" />
        <line x1="10" y1="1.2" x2="${hc.w - 10}" y2="1.2" stroke="${hubSheen}" stroke-width="1" />
        <circle cx="16" cy="24" r="4" fill="${hubStroke}" filter="url(#glowAmber)" />
        <text x="27" y="28" fill="${hubTitleCol}" font-family="Inter, sans-serif" font-size="11.5" font-weight="700" letter-spacing="0.02em">eBPF Hub</text>
        <text x="16" y="46" fill="${hubSubCol}" font-family="JetBrains Mono, monospace" font-size="9.5">6 kernel hooks</text>
      </g>`;

    for (const p of procs) {
      const c = coords.get(p.id);
      const pState = (state.processStates[p.pid] || "running").toLowerCase();
      const sColor = pState === "killed" ? "#EF4444" : pState === "paused" ? "#F59E0B" : "#10B981";
      const sBg = pState === "killed" ? "rgba(239,68,68,0.16)" : pState === "paused" ? "rgba(245,158,11,0.16)" : "rgba(16,185,129,0.14)";
      const borderCol = pState === "killed" || p.maxSeverity === "CRITICAL"
        ? "rgba(239,68,68,0.72)"
        : pState === "paused" ? "rgba(245,158,11,0.72)"
        : styles.getPropertyValue("--node-stroke").trim();
      const glow = pState === "killed" || p.maxSeverity === "CRITICAL" ? "glowCrimson" : pState === "paused" ? "glowAmber" : "glowEmerald";
      const ambient = pState === "killed" || p.maxSeverity === "CRITICAL"
        ? "nodeGlowCrimson"
        : pState === "paused" ? "nodeGlowAmber"
        : "nodeGlowEmerald";
      nodeMarkup += `
        <g class="topo-node" data-node-id="${p.id}" data-pid="${p.pid}" transform="translate(${c.x}, ${c.y})" filter="url(#${ambient})">
          <title>Click to inspect PID ${p.pid} (/proc PCB) &amp; filter Event Stream</title>
          <rect class="node-box" width="${c.w}" height="${c.h}" rx="9" fill="${glassFill}" stroke="${borderCol}" stroke-width="1.2" />
          <line x1="10" y1="1.2" x2="${c.w - 10}" y2="1.2" stroke="rgba(255,255,255,${isDark ? "0.14" : "0"})" stroke-width="1" />
          <circle cx="14" cy="22" r="3.8" fill="${sColor}" filter="url(#${glow})" />
          <text x="24" y="26" fill="${textPrimary}" font-family="JetBrains Mono, monospace" font-size="11.5" font-weight="600">${escapeHtml(p.comm.slice(0, 11))}</text>
          <rect x="130" y="12" width="58" height="19" rx="4" fill="${sBg}" stroke="${sColor}" stroke-width="0.85" />
          <text x="159" y="24.5" text-anchor="middle" fill="${sColor}" font-family="JetBrains Mono, monospace" font-size="8" font-weight="700" letter-spacing="0.05em">${pState.toUpperCase()}</text>
          <line x1="12" y1="38" x2="${c.w - 12}" y2="38" stroke="${divider}" stroke-width="1" />
          <text x="12" y="53" fill="${textMuted}" font-family="JetBrains Mono, monospace" font-size="10">PID ${p.pid}</text>
          <text x="${c.w - 12}" y="53" text-anchor="end" fill="${textMuted}" font-family="JetBrains Mono, monospace" font-size="10">${p.count} evts</text>
        </g>`;
    }

    for (const r of visibleResources) {
      const c = coords.get(r.id);
      const col = r.kind === "net" ? "#F59E0B" : "#EF4444";
      const ambient = r.kind === "net" ? "nodeGlowAmber" : "nodeGlowCrimson";
      const tag = r.kind === "net" ? "SOCKET" : (r.badgeCount ? "DIR BURST" : "FILE");
      const shortLbl = r.label.length > 26 ? "…" + r.label.slice(-25) : r.label;
      const badgeMarkup = r.badgeCount
        ? `<rect x="${c.w - 60}" y="6" width="52" height="15" rx="4" fill="${col}" /><text x="${c.w - 34}" y="16.5" text-anchor="middle" fill="#FFFFFF" font-family="JetBrains Mono, monospace" font-size="7.5" font-weight="700">${escapeHtml(r.badgeCount)}</text>`
        : "";
      nodeMarkup += `
        <g class="topo-node" data-node-id="${escapeHtml(r.id)}" data-res-kind="${escapeHtml(r.kind)}" data-res-label="${escapeHtml(r.label)}" data-res-dir="${escapeHtml(r.dir)}" data-res-burst="${r.isBurst ? "1" : "0"}" data-from-pid="${r.fromPid}" transform="translate(${c.x}, ${c.y})" filter="url(#${ambient})">
          <title>${escapeHtml(r.tooltip)} · Click to filter Event Stream</title>
          <rect class="node-box" width="${c.w}" height="${c.h}" rx="8" fill="${glassFill}" stroke="${col}" stroke-opacity="0.72" stroke-width="1.15" />
          <line x1="9" y1="1.2" x2="${c.w - 9}" y2="1.2" stroke="rgba(255,255,255,${isDark ? "0.1" : "0"})" stroke-width="1" />
          <text x="10" y="17" fill="${col}" font-family="JetBrains Mono, monospace" font-size="8.2" font-weight="700" letter-spacing="0.06em">${tag}</text>
          ${badgeMarkup}
          <text x="10" y="33" fill="${textPrimary}" font-family="JetBrains Mono, monospace" font-size="9.5">${escapeHtml(shortLbl)}</text>
        </g>`;
    }

    const padX = 24, padY = 30;
    const contentW = hasRes ? resX + resW : procX + procW;
    state.topoBaseVB = { x: -padX, y: -padY, w: contentW + padX * 2, h: canvasH + padY * 2 };
    svg.setAttribute("preserveAspectRatio", "xMidYMid meet");
    svg.style.minWidth = "";
    svg.style.height = "";
    svg.innerHTML = edgeMarkup + nodeMarkup;
    applyTopoViewBox();
    updateTopologyHighlight();

    svg.querySelectorAll(".topo-node").forEach((g) => {
      g.addEventListener("mouseenter", () => {
        state.hoveredNodeId = g.getAttribute("data-node-id");
        updateTopologyHighlight();
      });
      g.addEventListener("mouseleave", () => {
        state.hoveredNodeId = null;
        updateTopologyHighlight();
      });
      g.addEventListener("click", (e) => {
        if (state.topoDidDrag) return;
        e.stopPropagation();
        const nodeId = g.getAttribute("data-node-id");

        // eBPF Hub -> switch directly to eBPF Kernel Inspector tab
        if (nodeId === hubId) {
          switchTab("kernel");
          showToast("Opened eBPF Kernel Inspector.");
          return;
        }

        // Process Node -> /proc PCB + toggle PID filter in Event Stream
        const pidAttr = g.getAttribute("data-pid");
        if (pidAttr) {
          const pid = Number(pidAttr);
          state.selectedPid = pid;
          state.userPinnedEvent = true;
          const alreadyFiltered = state.activeNodeFilter && state.activeNodeFilter.type === "pid" && state.activeNodeFilter.pid === pid;
          state.activeNodeFilter = alreadyFiltered ? null : { type: "pid", pid };
          if (state.activeNodeFilter) {
            state.activeStageFilter = null;
            state.activeZoneFilter = null;
          }
          updateControlButtons();
          fetchProcessInternals(pid);
          syncFilterUI();
          const displayed = getDisplayedEvents();
          const filtered = displayed.filter((ev) => matchesFilter(ev, displayed));
          autoSelectForensicEvent(filtered.length ? filtered : displayed, { force: true, pin: true });
          renderEventFeed(displayed);
          updateTopologyHighlight();
          if (filtered.length) scrollToEventRow(state.selectedEventId);
          return;
        }

        // FILE / DIR BURST / SOCKET Node -> toggle resource filter in Event Stream
        const resKind = g.getAttribute("data-res-kind");
        if (resKind) {
          const same = state.activeNodeFilter && state.activeNodeFilter.type === "resource" && state.activeNodeFilter.id === nodeId;
          state.activeNodeFilter = same
            ? null
            : {
                type: "resource",
                id: nodeId,
                kind: resKind,
                label: g.getAttribute("data-res-label") || "",
                dir: g.getAttribute("data-res-dir") || "",
                isBurst: g.getAttribute("data-res-burst") === "1",
                fromPid: Number(g.getAttribute("data-from-pid")) || null,
              };
          if (state.activeNodeFilter) {
            state.activeStageFilter = null;
            state.activeZoneFilter = null;
            state.userPinnedEvent = true;
          }
          syncFilterUI();
          const displayed = getDisplayedEvents();
          const filtered = displayed.filter((ev) => matchesFilter(ev, displayed));
          autoSelectForensicEvent(filtered.length ? filtered : displayed, { force: true, pin: Boolean(state.activeNodeFilter) });
          renderEventFeed(displayed);
          updateTopologyHighlight();
          if (filtered.length) scrollToEventRow(state.selectedEventId);
        }
      });
    });
  }

  // ── /proc PCB & FD Inspector ──────────────────────────────────────────
  async function fetchProcessInternals(pid) {
    if (!pid) return;
    try {
      const qs = state.activeSessionId ? `?session_id=${encodeURIComponent(state.activeSessionId)}` : "";
      const pcb = await fetchJson(`/api/process/${pid}/internals${qs}`);
      const fdChips = (pcb.fds || [])
        .slice(0, 8)
        .map((fd) => `<span class="fd-chip" title="fd ${escapeHtml(fd.fd)}: ${escapeHtml(fd.target)}">fd:${escapeHtml(fd.fd)} ${escapeHtml(fd.target.slice(-22))}</span>`)
        .join("");
      const stColor = pcb.state_code === "T" ? "var(--sem-amber)" : pcb.state_code === "Z" ? "var(--sem-crimson)" : "var(--sem-emerald)";
      el.pcbInspector.innerHTML = `
        <div class="pcb-metrics">
          <div class="pcb-stat"><span class="pcb-stat-k">PID / PPID</span><span class="pcb-stat-v">${pcb.pid} / ${pcb.ppid}</span></div>
          <div class="pcb-stat"><span class="pcb-stat-k">UID / User</span><span class="pcb-stat-v">${pcb.uid} (${escapeHtml(pcb.user)})</span></div>
          <div class="pcb-stat"><span class="pcb-stat-k">Kernel State</span><span class="pcb-stat-v" style="color:${stColor}">${escapeHtml(pcb.kernel_state)}</span></div>
          <div class="pcb-stat"><span class="pcb-stat-k">RSS Memory</span><span class="pcb-stat-v">${pcb.rss_mb} MB</span></div>
          <div class="pcb-stat"><span class="pcb-stat-k">Threads</span><span class="pcb-stat-v">${pcb.threads}</span></div>
          <div class="pcb-stat"><span class="pcb-stat-k">Open FDs</span><span class="pcb-stat-v">${pcb.fd_count} (${pcb.source === "live_proc" ? "/proc" : "sim"})</span></div>
        </div>
        <div class="pcb-fds">${fdChips}</div>`;
    } catch {
      // ignore transient errors
    }
  }

  // ── Event Density Sparkline & Raw Kernel Stream Drawer ────────────────
  function renderDensitySparkline() {
    const events = state.events;
    if (!events.length) {
      el.densitySparkline.innerHTML = `<span class="spark-empty">No recorded spikes yet — click spikes to jump during replay</span>`;
      return;
    }
    el.densitySparkline.innerHTML = events
      .map((evt, idx) => {
        const h = evt.severity === "CRITICAL" ? "100%" : evt.severity === "WARNING" ? "66%" : "36%";
        const col = evt.severity === "CRITICAL" ? "#DC2626" : evt.severity === "WARNING" ? "#D97706" : "#10B981";
        return `<button type="button" class="spark-bar" data-jump-idx="${idx + 1}" style="height:${h};background:${col}" title="#${idx + 1} ${escapeHtml(evt.severity)}: ${escapeHtml(evt.syscall)} ${escapeHtml(evt.target)}"></button>`;
      })
      .join("");
    el.densitySparkline.querySelectorAll(".spark-bar").forEach((bar) => {
      bar.addEventListener("click", () => {
        stopReplayTimer();
        const idx = Number(bar.getAttribute("data-jump-idx"));
        state.replayIndex = idx;
        const activeEvt = state.events[Math.max(0, idx - 1)];
        if (activeEvt) {
          state.selectedEventId = activeEvt.id;
          state.selectedPid = activeEvt.pid;
          state.userPinnedEvent = true;
          renderInspector(activeEvt);
          fetchProcessInternals(activeEvt.pid);
        }
        renderAll();
        if (activeEvt) scrollToEventRow(activeEvt.id);
      });
    });
  }

  function renderRawKernelLog(events) {
    if (!events.length) {
      el.rawLogOutput.textContent = "Awaiting kernel trace lines…";
      return;
    }
    const lines = events.map((e) => {
      const hook =
        e.syscall === "tcp_v4_connect" ? "kprobe:tcp_v4_connect" :
        e.syscall === "openat" ? "sys_enter_openat" :
        e.syscall === "execve" ? "sys_enter_execve" :
        e.syscall === "unlinkat" ? "sys_enter_unlinkat" : e.syscall;
      const mitre = e.mitre_tag ? ` mitre="${e.mitre_tag}"` : "";
      return `[${formatTime(e.timestamp)}] pid=${e.pid} ppid=${e.ppid} comm=${e.comm} hook=${hook} target=${e.target} risk=${e.severity}${mitre}`;
    });
    el.rawLogOutput.textContent = lines.join("\n");
    el.rawLogOutput.scrollTop = el.rawLogOutput.scrollHeight;
  }

  // ── TAB 2: SVG Analytics Charts & Session Diff ────────────────────────
  function renderAnalytics(events) {
    renderThroughputChart(events);
    renderDonutChart(events);
    renderSeverityChart(events);
  }

  function renderThroughputChart(events) {
    const svg = el.throughputChartSvg;
    const styles = getComputedStyle(el.html);
    const accent = styles.getPropertyValue("--accent").trim();
    const grid = styles.getPropertyValue("--grid-line").trim();
    const muted = styles.getPropertyValue("--text-muted").trim();
    if (!events.length) {
      el.peakRateBadge.textContent = "Peak: 0 evt/s";
      svg.setAttribute("viewBox", "0 0 600 220");
      svg.innerHTML = `<text x="300" y="115" text-anchor="middle" fill="${muted}" font-family="Inter, sans-serif" font-size="13">Run any scenario to plot live syscalls/second throughput.</text>`;
      return;
    }
    const minTs = Math.min(...events.map((e) => Number(e.timestamp_ms) || 0));
    const bucketMap = new Map();
    for (const e of events) {
      const sec = Math.max(0, Math.floor(((Number(e.timestamp_ms) || minTs) - minTs) / 1000));
      bucketMap.set(sec, (bucketMap.get(sec) || 0) + 1);
    }
    const maxSec = Math.max(4, ...bucketMap.keys());
    const points = Array.from({ length: maxSec + 1 }, (_, s) => ({ sec: s, val: bucketMap.get(s) || 0 }));
    const maxVal = Math.max(2, ...points.map((p) => p.val));
    el.peakRateBadge.textContent = `Peak: ${maxVal} evt/s`;
    const W = 640, H = 220, padL = 42, padR = 18, padT = 18, padB = 30;
    const innerW = W - padL - padR, innerH = H - padT - padB;
    const xOf = (s) => padL + (s / maxSec) * innerW;
    const yOf = (v) => padT + innerH - (v / maxVal) * innerH;
    let markup = `<defs><linearGradient id="thrGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${accent}" stop-opacity="0.34"/><stop offset="100%" stop-color="${accent}" stop-opacity="0.02"/></linearGradient></defs>`;
    for (let i = 0; i <= 4; i += 1) {
      const y = padT + (i / 4) * innerH;
      markup += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="${grid}" /><text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="${muted}" font-family="JetBrains Mono, monospace" font-size="10">${Math.round(maxVal * (1 - i / 4))}</text>`;
    }
    const linePts = points.map((p) => `${xOf(p.sec).toFixed(1)},${yOf(p.val).toFixed(1)}`).join(" ");
    markup += `<polygon points="${xOf(0)},${padT + innerH} ${linePts} ${xOf(maxSec)},${padT + innerH}" fill="url(#thrGrad)" />`;
    markup += `<polyline points="${linePts}" fill="none" stroke="${accent}" stroke-width="2.5" stroke-linejoin="round" />`;
    points.forEach((p) => {
      markup += `<circle cx="${xOf(p.sec).toFixed(1)}" cy="${yOf(p.val).toFixed(1)}" r="3.5" fill="${accent}" /><text x="${xOf(p.sec).toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="${muted}" font-family="JetBrains Mono, monospace" font-size="10">${p.sec}s</text>`;
    });
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = markup;
  }

  function renderDonutChart(events) {
    const svg = el.donutChartSvg, legend = el.donutLegend;
    const styles = getComputedStyle(el.html);
    const buckets = [
      { key: "openat", label: "openat", color: "#0EA5E9", count: 0 },
      { key: "execve", label: "execve", color: "#8B5CF6", count: 0 },
      { key: "tcp_v4_connect", label: "tcp_v4_connect", color: "#E58C5A", count: 0 },
      { key: "unlinkat", label: "unlinkat", color: "#DC2626", count: 0 },
    ];
    const map = new Map(buckets.map((b) => [b.key, b]));
    for (const e of events) { const b = map.get(String(e.syscall || "").toLowerCase()); if (b) b.count += 1; }
    const total = buckets.reduce((s, b) => s + b.count, 0);
    el.donutTotalBadge.textContent = `${total} total`;
    const r = 74, circ = 2 * Math.PI * r;
    let offset = 0;
    let markup = `<circle cx="110" cy="110" r="${r}" fill="none" stroke="${styles.getPropertyValue("--grid-line").trim()}" stroke-width="24" />`;
    if (total > 0) {
      for (const b of buckets) {
        if (!b.count) continue;
        const dash = (b.count / total) * circ;
        markup += `<circle cx="110" cy="110" r="${r}" fill="none" stroke="${b.color}" stroke-width="24" stroke-dasharray="${dash.toFixed(2)} ${(circ - dash).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 110 110)" />`;
        offset += dash;
      }
    }
    markup += `<text x="110" y="106" text-anchor="middle" fill="${styles.getPropertyValue("--text-primary").trim()}" font-family="Merriweather, Georgia, serif" font-size="28" font-weight="700">${total}</text><text x="110" y="126" text-anchor="middle" fill="${styles.getPropertyValue("--text-muted").trim()}" font-family="Inter, sans-serif" font-size="10" letter-spacing="0.1em">SYSCALLS</text>`;
    svg.innerHTML = markup;
    legend.innerHTML = buckets.map((b) => `<div class="donut-legend-row"><span class="donut-legend-label"><i class="legend-dot" style="background:${b.color}"></i><span class="mono">${b.label}</span></span><span class="mono">${b.count} <span class="cell-muted">(${total ? Math.round((b.count / total) * 100) : 0}%)</span></span></div>`).join("");
  }

  function renderSeverityChart(events) {
    const svg = el.severityChartSvg;
    const styles = getComputedStyle(el.html);
    const grid = styles.getPropertyValue("--grid-line").trim();
    const muted = styles.getPropertyValue("--text-muted").trim();
    if (!events.length) {
      svg.setAttribute("viewBox", "0 0 920 220");
      svg.innerHTML = `<text x="460" y="115" text-anchor="middle" fill="${muted}" font-family="Inter, sans-serif" font-size="13">Severity spikes will appear here as telemetry events are evaluated.</text>`;
      return;
    }
    const binSize = Math.max(1, Math.ceil(events.length / Math.min(12, Math.max(4, Math.ceil(events.length / 2)))));
    const bins = [];
    for (let i = 0; i < events.length; i += binSize) {
      const slice = events.slice(i, i + binSize);
      bins.push({
        label: `#${i + 1}-${i + slice.length}`,
        info: slice.filter((e) => e.severity === "INFO").length,
        warn: slice.filter((e) => e.severity === "WARNING").length,
        crit: slice.filter((e) => e.severity === "CRITICAL").length,
      });
    }
    const maxStack = Math.max(1, ...bins.map((b) => b.info + b.warn + b.crit));
    const W = 920, H = 220, padL = 42, padR = 16, padT = 18, padB = 30;
    const stepW = (W - padL - padR) / bins.length, barW = Math.min(44, stepW * 0.58);
    let markup = "";
    for (let i = 0; i <= 4; i += 1) {
      const y = padT + (i / 4) * (H - padT - padB);
      markup += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="${grid}" /><text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="${muted}" font-family="JetBrains Mono, monospace" font-size="10">${Math.round(maxStack * (1 - i / 4))}</text>`;
    }
    bins.forEach((b, idx) => {
      const x = padL + idx * stepW + (stepW - barW) / 2;
      let yB = H - padB;
      for (const seg of [{ v: b.info, c: "#10B981" }, { v: b.warn, c: "#D97706" }, { v: b.crit, c: "#DC2626" }]) {
        if (!seg.v) continue;
        const h = (seg.v / maxStack) * (H - padT - padB);
        yB -= h;
        markup += `<rect x="${x.toFixed(1)}" y="${yB.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="3" fill="${seg.c}" opacity="0.92" />`;
      }
      markup += `<text x="${(x + barW / 2).toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="${muted}" font-family="JetBrains Mono, monospace" font-size="9.5">${b.label}</text>`;
    });
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = markup;
  }

  async function runQuickDiff() {
    try {
      const diff = await fetchJson("/api/sessions/diff?preset=clean_vs_infected");
      renderDiffResult(diff);
    } catch (err) {
      showToast(`Diff error: ${err.message}`);
    }
  }

  async function runCustomDiff() {
    const b = el.diffBaselineSelect.value || "clean-baseline";
    const t = el.diffTargetSelect.value || "infected-preset";
    try {
      const diff = await fetchJson(`/api/sessions/diff?baseline=${encodeURIComponent(b)}&target=${encodeURIComponent(t)}`);
      renderDiffResult(diff);
    } catch (err) {
      showToast(`Diff error: ${err.message}`);
    }
  }

  function renderDiffResult(diff) {
    const d = diff.deltas || {};
    const fmt = (n) => (n > 0 ? `+${n}` : `${n}`);
    el.diffDeltaBadges.innerHTML = `
      <span class="delta-chip ${d.hidden_child_processes > 0 ? "pos" : ""}">${fmt(d.hidden_child_processes)} Hidden Child Processes</span>
      <span class="delta-chip ${d.sensitive_file_reads > 0 ? "pos" : ""}">${fmt(d.sensitive_file_reads)} Sensitive File Reads</span>
      <span class="delta-chip ${d.outbound_sockets > 0 ? "pos" : ""}">${fmt(d.outbound_sockets)} Outbound Sockets</span>
      <span class="delta-chip ${d.file_deletions > 0 ? "pos" : ""}">${fmt(d.file_deletions)} File Deletions</span>
      <span class="delta-chip ${d.critical_alerts > 0 ? "pos" : ""}">${fmt(d.critical_alerts)} Critical Alerts</span>`;

    el.diffBaseTitle.textContent = diff.baseline.session.command.slice(0, 36);
    el.diffTargetTitle.textContent = diff.target.session.command.slice(0, 36);
    const bRisk = diff.baseline.summary.risk_level || "SAFE";
    const tRisk = diff.target.summary.risk_level || "MALICIOUS";
    el.diffBaseRisk.textContent = bRisk;
    el.diffBaseRisk.className = `risk-pill-sm ${bRisk === "SAFE" ? "safe" : "malicious"}`;
    el.diffTargetRisk.textContent = tRisk;
    el.diffTargetRisk.className = `risk-pill-sm ${tRisk === "SAFE" ? "safe" : "malicious"}`;

    const baseRows = [...(diff.comparison.shared || []), ...(diff.comparison.only_in_baseline || [])];
    el.diffBaselineList.innerHTML = baseRows.map((e) => `<div class="diff-row base"><div class="mono"><strong>${escapeHtml(e.syscall)}</strong> ${escapeHtml(e.target)}</div><div class="cell-muted">${escapeHtml(e.reason || "Baseline behavior")}</div></div>`).join("") || `<div class="cell-muted">No baseline syscalls.</div>`;

    const tgtRows = diff.comparison.only_in_target || [];
    el.diffTargetList.innerHTML = tgtRows.map((e) => `<div class="diff-row anom"><div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;"><span class="mono"><strong>${escapeHtml(e.syscall)}</strong> ${escapeHtml(e.target)}</span><span class="badge badge-${(e.severity || "INFO").toLowerCase()}">${escapeHtml(e.severity)}</span></div><div class="cell-muted">${escapeHtml(e.reason)}${e.mitre_tag ? ` · <span class="mono">${escapeHtml(e.mitre_tag)}</span>` : ""}</div></div>`).join("") || `<div class="cell-muted">Zero new anomalous syscalls vs baseline.</div>`;
  }

  // ── Timeline, Rules, Kernel, Controls, API & Socket.IO ────────────────
  function renderTimeline() {
    const total = state.events.length;
    const current = state.replayIndex === null ? total : state.replayIndex;
    el.timelineSlider.max = String(total);
    el.timelineSlider.value = String(current);
    el.timelineSlider.disabled = total === 0;
    el.btnReplayPlay.disabled = total === 0;
    el.timelineReadout.textContent = `${current} / ${total} events`;
    el.timelineTicks.innerHTML = total === 0 ? "" : state.events.map((evt, idx) => {
      if (evt.severity === "INFO") return "";
      const pct = total <= 1 ? 50 : (idx / (total - 1)) * 100;
      return `<span class="tick-mark" style="left:${pct}%;background:${evt.severity === "CRITICAL" ? "#DC2626" : "#D97706"}"></span>`;
    }).join("");
    const dot = el.liveIndicator.querySelector(".status-dot");
    dot.className = "status-dot";
    if (state.replayIndex !== null) { el.liveIndicatorText.textContent = "REPLAY"; dot.classList.add("paused"); el.btnReturnLive.disabled = false; }
    else if (state.sessionRunning) { el.liveIndicatorText.textContent = "LIVE"; dot.classList.add("live"); el.btnReturnLive.disabled = true; }
    else if (total > 0) { el.liveIndicatorText.textContent = "RECORDED"; dot.classList.add("online"); el.btnReturnLive.disabled = true; }
    else { el.liveIndicatorText.textContent = "IDLE"; el.btnReturnLive.disabled = true; }
  }

  function updateControlButtons() {
    const hasSession = Boolean(state.activeSessionId), hasPid = state.selectedPid !== null;
    el.selectedPidBadge.textContent = hasPid ? `PID: ${state.selectedPid}` : "PID: —";
    el.btnPause.disabled = !hasPid;
    el.btnResume.disabled = !hasPid;
    el.btnKill.disabled = !hasPid;
    el.btnExportHtml.disabled = !hasSession;
    el.btnExportJson.disabled = !hasSession;
  }

  async function fetchJson(url, opts) {
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function refreshHealth() {
    try {
      const data = await fetchJson("/api/health");
      state.mode = data.mode || "mock";
      el.modeBadgeText.textContent = state.mode === "ebpf" ? "LIVE EBPF" : "MOCK MODE";
      el.connDot.classList.add("online");
    } catch {
      el.modeBadgeText.textContent = "OFFLINE";
      el.connDot.classList.remove("online");
    }
  }

  async function refreshSessions() {
    try {
      const data = await fetchJson("/api/sessions");
      const sessions = data.sessions || [];
      state.sessionsList = sessions;
      const current = el.sessionSelect.value || state.activeSessionId || "";
      if (!sessions.length) {
        el.sessionSelect.innerHTML = `<option value="">No session loaded</option>`;
      } else {
        el.sessionSelect.innerHTML = `<option value="">Select recorded session…</option>` +
          sessions.map((s) => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.id)} · ${escapeHtml(s.command.slice(0, 24))} (${s.event_count})</option>`).join("");
        if (current) el.sessionSelect.value = current;
      }
      // Populate Session Diff dropdowns
      const opts = sessions.map((s) => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.id)} · ${escapeHtml(s.risk_level)} (${s.event_count})</option>`).join("");
      el.diffBaselineSelect.innerHTML = `<option value="clean-baseline">Clean Calculator (Baseline)</option>${opts}`;
      el.diffTargetSelect.innerHTML = `<option value="infected-preset">Infected Calculator (Preset)</option>${opts}`;
    } catch {
      // ignore transient error
    }
  }

  async function refreshRules() {
    try {
      const data = await fetchJson("/api/rules");
      state.rules = data.rules || [];
      el.rulesCountBadge.textContent = String(data.enabled_count ?? state.rules.filter((r) => r.enabled).length);
      renderRulesList();
    } catch {
      // ignore
    }
  }

  function renderRulesList() {
    const filtered = state.rules.filter((r) => state.ruleProfileFilter === "all" || r.profile === state.ruleProfileFilter || r.profile === "all");
    el.ruleStudioSummary.textContent = `${filtered.filter((r) => r.enabled).length} / ${filtered.length} enabled`;
    el.rulesListContainer.innerHTML = filtered.map((r) => {
      const sev = (r.severity || "INFO").toLowerCase();
      return `<div class="rule-row ${r.enabled ? "" : "disabled"}"><div class="rule-main"><div class="rule-title-line"><span class="rule-name">${escapeHtml(r.name)}</span><span class="badge badge-${sev}">${escapeHtml(r.severity)}</span>${r.custom ? `<span class="profile-chip" style="border-color:var(--accent);color:var(--accent)">CUSTOM</span>` : ""}</div><div class="rule-pattern" title="${escapeHtml(r.pattern)}">${escapeHtml(r.pattern)}</div><div class="rule-meta-line"><span class="profile-chip">${escapeHtml(r.profile)}</span><span class="profile-chip mono">${escapeHtml(r.syscall)}</span><span class="mitre-pill">${escapeHtml(r.mitre_tag || "Baseline")}</span></div></div><label class="switch sm"><input type="checkbox" class="rule-toggle-input" data-rule-id="${escapeHtml(r.id)}" ${r.enabled ? "checked" : ""} /><span class="switch-slider"></span></label></div>`;
    }).join("");
    el.rulesListContainer.querySelectorAll(".rule-toggle-input").forEach((input) => {
      input.addEventListener("change", async () => {
        try {
          await fetchJson("/api/rules/toggle", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rule_id: input.getAttribute("data-rule-id"), enabled: input.checked }) });
          showToast(`Rule ${input.checked ? "enabled" : "disabled"} live.`);
          await refreshRules();
        } catch (err) {
          input.checked = !input.checked;
          showToast(`Toggle failed: ${err.message}`);
        }
      });
    });
  }

  async function refreshKernelStatus() {
    try {
      const data = await fetchJson("/api/kernel/status");
      const rb = data.ring_buffer || {};
      el.kernEventsProcessed.textContent = String(rb.events_processed ?? 0);
      el.kernBufferUtil.textContent = `${Number(rb.utilization_pct ?? 0).toFixed(1)}%`;
      el.kernBufferFill.style.width = `${Math.min(100, Number(rb.utilization_pct ?? 0))}%`;
      el.kernBufferRate.textContent = `${Number(rb.events_per_sec ?? 0).toFixed(2)} evt/sec`;
      el.kernDropped.textContent = String(rb.dropped_events ?? 0);
      el.kernTrackedCount.textContent = String(rb.tracked_count ?? 0);
      el.kernHostOs.textContent = data.host_os || "—";
      el.kernBufferType.textContent = rb.type || "BPF_PERF_OUTPUT";
      el.kernScratchMeta.textContent = `Scratch Map: ${rb.scratch_map || "BPF_PERCPU_ARRAY"} · Mode: ${String(data.mode || "mock").toUpperCase()}`;
      el.kernelHooksBody.innerHTML = (data.hooks || []).map((h) => `<tr><td><div class="mono">${escapeHtml(h.hook)}</div><div class="cell-muted">${escapeHtml(h.description)}</div></td><td><span class="profile-chip mono">${escapeHtml(h.type)}</span></td><td><span class="badge ${h.status === "ATTACHED" ? "badge-info" : "badge-file"}">${escapeHtml(h.status)}</span></td><td class="right mono">${h.hits}</td></tr>`).join("");
      const pids = data.tracked_pids || [];
      el.trackedPidsBody.innerHTML = pids.length ? pids.map((p) => {
        const st = (p.state || "running").toUpperCase();
        const stCls = st === "KILLED" ? "badge-critical" : st === "PAUSED" ? "badge-warning" : "badge-info";
        const pkCls = p.max_severity === "CRITICAL" ? "badge-critical" : p.max_severity === "WARNING" ? "badge-warning" : "badge-info";
        return `<tr><td class="mono">${p.pid}</td><td class="mono cell-muted">${p.ppid}</td><td class="mono">${escapeHtml(p.comm)}</td><td><span class="badge ${stCls}">${st}</span></td><td class="right mono">${p.event_count}</td><td><span class="badge ${pkCls}">${escapeHtml(p.max_severity)}</span></td></tr>`;
      }).join("") : `<tr><td colspan="6" class="cell-muted" style="text-align:center;padding:20px;">No PIDs registered yet.</td></tr>`;
    } catch {
      // ignore
    }
  }

  async function loadSession(sessionId) {
    if (!sessionId) return;
    stopReplayTimer();
    try {
      const data = await fetchJson(`/api/sessions/${encodeURIComponent(sessionId)}/events`);
      state.activeSessionId = sessionId;
      state.events = data.events || [];
      state.sessionRunning = data.session?.status === "running";
      state.replayIndex = null;
      state.userPinnedEvent = false;
      state.activeStageFilter = null;
      state.activeNodeFilter = null;
      state.activeZoneFilter = null;
      state.topoZoom = 1;
      state.topoPanX = 0;
      state.topoPanY = 0;
      el.sessionSelect.value = sessionId;
      autoSelectForensicEvent(state.events, { force: true, pin: false });
      renderAll();
      if (state.selectedPid) fetchProcessInternals(state.selectedPid);
    } catch (err) {
      showToast(`Load failed: ${err.message}`);
    }
  }

  async function startSession({ scenario = null } = {}) {
    stopReplayTimer();
    const payload = { profile: el.profileSelect.value, auto_freeze: el.autoFreezeToggle.checked, speed: state.speed };
    if (scenario) { payload.scenario = scenario; payload.demo = true; }
    else {
      const raw = el.targetInput.value.trim();
      if (!raw) { showToast("Enter a target command or PID first."); return; }
      if (state.targetMode === "pid") {
        const pidNum = Number(raw);
        if (!Number.isInteger(pidNum) || pidNum <= 0) { showToast("Enter a valid positive integer PID."); return; }
        payload.pid = pidNum;
      } else { payload.command = raw; }
    }
    try {
      state.events = [];
      state.processStates = {};
      state.selectedPid = null;
      state.selectedEventId = null;
      state.userPinnedEvent = false;
      state.replayIndex = null;
      state.activeZoneFilter = null;
      state.activeStageFilter = null;
      state.activeNodeFilter = null;
      state.topoZoom = 1;
      state.topoPanX = 0;
      state.topoPanY = 0;
      renderInspector(null);
      const res = await fetchJson("/api/session/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      state.activeSessionId = res.session.id;
      state.sessionRunning = true;
      showToast(`Session ${res.session.id} started (${state.speed}x)`);
      await refreshSessions();
      el.sessionSelect.value = res.session.id;
      renderAll();
      if (!state.socket || !state.socket.connected) startPollingFallback(res.session.id);
    } catch (err) {
      showToast(`Launch error: ${err.message}`);
    }
  }

  async function controlProcess(action, pidOverride = null, allowRemaining = false) {
    const pid = pidOverride ?? state.selectedPid;
    if (pid === null) return;
    try {
      const res = await fetchJson(`/api/process/${pid}/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ session_id: state.activeSessionId, allow_remaining: allowRemaining }) });
      state.processStates[pid] = res.state || action;
      renderTopology(getDisplayedEvents());
      fetchProcessInternals(pid);
      if (state.activeTab === "kernel") refreshKernelStatus();
      showToast(`PID ${pid}: ${action.toUpperCase()} (${res.signal || res.state})`);
    } catch (err) {
      showToast(`Control failed: ${err.message}`);
    }
  }

  function enqueueFreeze(prompt) {
    triggerHeroThreatPulse();
    state.freezeQueue.push(prompt);
    if (!state.activeFreeze) showNextFreeze();
  }
  function showNextFreeze() {
    if (!state.freezeQueue.length) { state.activeFreeze = null; el.freezeModal.classList.add("hidden"); return; }
    const f = state.freezeQueue.shift();
    state.activeFreeze = f;
    el.freezeProcess.textContent = `PID ${f.pid} (${f.comm || "unknown"})`;
    el.freezeSyscall.textContent = f.syscall || "—";
    el.freezeRule.textContent = f.rule_matched || "—";
    el.freezeMitre.textContent = f.mitre_tag || "T1059 Execution";
    el.freezeTarget.textContent = f.raw_call || f.target || "—";
    el.freezeReason.textContent = f.reason || "Critical rule violation detected.";
    el.freezeModal.classList.remove("hidden");
  }
  async function handleFreezeDecision(action) {
    if (!state.activeFreeze) return;
    const f = state.activeFreeze;
    await controlProcess(action, f.pid, action === "resume");
    showNextFreeze();
  }

  function stopReplayTimer() {
    if (state.replayTimer) { clearInterval(state.replayTimer); state.replayTimer = null; }
    el.replayIcon.innerHTML = `<polygon points="6 4 20 12 6 20 6 4"></polygon>`;
  }
  function toggleReplay() {
    if (state.replayTimer) { stopReplayTimer(); return; }
    if (!state.events.length) return;
    if (state.replayIndex === null || state.replayIndex >= state.events.length) state.replayIndex = 0;
    el.replayIcon.innerHTML = `<rect x="6" y="4" width="4" height="16"></rect><rect x="14" y="4" width="4" height="16"></rect>`;
    state.replayTimer = setInterval(() => {
      if (state.replayIndex >= state.events.length) { stopReplayTimer(); state.replayIndex = null; renderAll(); return; }
      state.replayIndex += 1;
      renderAll();
    }, Math.round(320 / state.speed));
  }

  function startPollingFallback(sessionId) {
    clearInterval(state.pollTimer);
    state.pollTimer = setInterval(async () => {
      if (state.activeSessionId !== sessionId) { clearInterval(state.pollTimer); return; }
      try {
        const data = await fetchJson(`/api/sessions/${encodeURIComponent(sessionId)}/events`);
        const prevLen = state.events.length;
        state.events = data.events || [];
        const newEvents = state.events.slice(prevLen);
        const hasNewCrit = newEvents.some((e) => e.severity === "CRITICAL");
        if (hasNewCrit) triggerHeroThreatPulse();
        state.sessionRunning = data.session?.status === "running";
        if (state.selectedPid === null && state.events.length) { state.selectedPid = state.events[0].pid; fetchProcessInternals(state.selectedPid); }
        if (!state.userPinnedEvent && (hasNewCrit || (prevLen === 0 && state.events.length > 0))) {
          autoSelectForensicEvent(state.events, { force: true, pin: false });
        }
        renderAll();
        if (state.activeTab === "kernel") refreshKernelStatus();
        if (!state.sessionRunning) { clearInterval(state.pollTimer); refreshSessions(); }
      } catch { clearInterval(state.pollTimer); }
    }, 400);
  }

  function initSocket() {
    if (typeof window.io !== "function") { el.modeBadgeText.textContent = "POLL MODE"; return; }
    const socket = window.io();
    state.socket = socket;
    socket.on("connect", () => el.connDot.classList.add("online"));
    socket.on("disconnect", () => el.connDot.classList.remove("online"));
    socket.on("server_status", (info) => { state.mode = info.mode || "mock"; el.modeBadgeText.textContent = state.mode === "ebpf" ? "LIVE EBPF" : "MOCK MODE"; });
    socket.on("telemetry_event", (msg) => {
      if (msg.session_id !== state.activeSessionId) return;
      const evt = msg.event;
      if (!state.events.some((e) => e.id === evt.id)) state.events.push(evt);
      if (evt.severity === "CRITICAL") triggerHeroThreatPulse();
      if (state.selectedPid === null) { state.selectedPid = evt.pid; fetchProcessInternals(evt.pid); }
      if (!state.processStates[evt.pid]) state.processStates[evt.pid] = "running";
      if (!state.userPinnedEvent && (evt.severity === "CRITICAL" || state.selectedEventId === null)) {
        state.selectedEventId = evt.id;
        state.selectedPid = evt.pid;
        renderInspector(evt);
        fetchProcessInternals(evt.pid);
      }
      renderAll();
      if (state.activeTab === "kernel") refreshKernelStatus();
    });
    socket.on("FREEZE_PROMPT", (prompt) => {
      if (prompt.session_id && prompt.session_id !== state.activeSessionId) return;
      state.processStates[prompt.pid] = "paused";
      renderTopology(getDisplayedEvents());
      enqueueFreeze(prompt);
    });
    socket.on("process_state", (msg) => {
      if (msg.pid != null && msg.state) {
        state.processStates[msg.pid] = msg.state;
        renderTopology(getDisplayedEvents());
      }
    });
    socket.on("rules_updated", () => refreshRules());
    socket.on("session_completed", (msg) => {
      if (msg.session_id !== state.activeSessionId) return;
      state.sessionRunning = false;
      renderAll();
      refreshSessions();
      refreshKernelStatus();
      showToast(`Session ${msg.session_id} ${msg.status}.`);
    });
  }

  // Wire Event Listeners
  el.themeToggle.addEventListener("click", () => applyTheme(state.theme === "dark" ? "light" : "dark"));
  document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab"))));
  el.subtabChartsBtn.addEventListener("click", () => switchAnalyticsSubtab("charts"));
  el.subtabDiffBtn.addEventListener("click", () => switchAnalyticsSubtab("diff"));
  el.quickDiffBtn.addEventListener("click", runQuickDiff);
  el.compareSessionsBtn.addEventListener("click", runCustomDiff);

  document.querySelectorAll(".speed-btn").forEach((btn) => btn.addEventListener("click", () => setPlaybackSpeed(btn.getAttribute("data-speed"))));
  el.runScenarioBtn.addEventListener("click", () => startSession({ scenario: el.scenarioSelect.value }));
  el.scenarioSelect.addEventListener("change", () => {
    el.profileSelect.value = el.scenarioSelect.value === "ransomware_burst" ? "ransomware_watch" : "strict";
  });
  el.launchBtn.addEventListener("click", () => startSession({ scenario: null }));
  el.targetInput.addEventListener("keydown", (e) => { if (e.key === "Enter") startSession({ scenario: null }); });
  [el.modeCmdBtn, el.modePidBtn].forEach((btn) => btn.addEventListener("click", () => {
    state.targetMode = btn.getAttribute("data-target-mode");
    el.modeCmdBtn.classList.toggle("active", state.targetMode === "cmd");
    el.modePidBtn.classList.toggle("active", state.targetMode === "pid");
    el.targetInput.placeholder = state.targetMode === "pid" ? "e.g. 41020" : "python3 demo/fake_calculator.py";
  }));
  el.sessionSelect.addEventListener("change", () => { if (el.sessionSelect.value) loadSession(el.sessionSelect.value); });
  el.autoFreezeToggle.addEventListener("change", async () => {
    const enabled = el.autoFreezeToggle.checked;
    if (state.activeSessionId) {
      try { await fetchJson(`/api/session/${encodeURIComponent(state.activeSessionId)}/auto-freeze`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled }) }); } catch { /* ignore */ }
    }
    showToast(`Auto-Freeze Defense ${enabled ? "enabled" : "disabled"}.`);
  });

  document.querySelectorAll(".pill-btn[data-filter]").forEach((pill) => pill.addEventListener("click", () => {
    state.activeFilter = pill.getAttribute("data-filter");
    syncFilterUI();
    renderEventFeed(getDisplayedEvents());
  }));

  // Interactive KPI Counters -> toggle Event Stream category filter
  function handleKpiClick(item) {
    const target = item.getAttribute("data-kpi-filter");
    if (!target) return;
    state.activeFilter = state.activeFilter === target ? "all" : target;
    syncFilterUI();
    const displayed = getDisplayedEvents();
    const filtered = displayed.filter((ev) => matchesFilter(ev, displayed));
    if (state.activeFilter !== "all" && filtered.length) {
      autoSelectForensicEvent(filtered, { force: true, pin: true });
      updateTopologyHighlight();
      scrollToEventRow(state.selectedEventId);
    }
    renderEventFeed(displayed);
  }
  document.querySelectorAll(".kpi-item[data-kpi-filter]").forEach((item) => {
    item.addEventListener("click", () => handleKpiClick(item));
    item.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); handleKpiClick(item); }
    });
  });

  // Interactive Kill-Chain Stepper -> filter/scroll matching stage events
  function handleStageClick(stageEl) {
    const stage = Number(stageEl.getAttribute("data-stage"));
    state.activeStageFilter = state.activeStageFilter === stage ? null : stage;
    if (state.activeStageFilter !== null) {
      state.activeNodeFilter = null;
      state.activeZoneFilter = null;
      state.userPinnedEvent = true;
    } else {
      state.userPinnedEvent = false;
    }
    syncFilterUI();
    const displayed = getDisplayedEvents();
    const filtered = displayed.filter((ev) => matchesFilter(ev, displayed));
    if (filtered.length) {
      autoSelectForensicEvent(filtered, { force: true, pin: state.activeStageFilter !== null });
      renderEventFeed(displayed);
      scrollToEventRow(state.selectedEventId);
    } else {
      renderEventFeed(displayed);
    }
    updateTopologyHighlight();
  }
  el.killChainStepper.querySelectorAll(".kc-stage").forEach((stageEl) => {
    stageEl.addEventListener("click", () => handleStageClick(stageEl));
    stageEl.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); handleStageClick(stageEl); }
    });
  });

  // Interactive Blast Radius Pills -> toggle directory zone filter
  el.blastRadiusMap.querySelectorAll(".br-zone").forEach((btn) => btn.addEventListener("click", () => {
    const zone = btn.getAttribute("data-zone");
    state.activeZoneFilter = state.activeZoneFilter === zone ? null : zone;
    if (state.activeZoneFilter) {
      state.activeStageFilter = null;
      state.activeNodeFilter = null;
      state.userPinnedEvent = true;
    }
    syncFilterUI();
    const displayed = getDisplayedEvents();
    const filtered = displayed.filter((ev) => matchesFilter(ev, displayed));
    if (state.activeZoneFilter && filtered.length) {
      autoSelectForensicEvent(filtered, { force: true, pin: true });
      scrollToEventRow(state.selectedEventId);
    }
    renderEventFeed(displayed);
    updateTopologyHighlight();
  }));

  // Active Filter Chip (clear stage / zone / node filter in one click)
  el.activeFilterChip.addEventListener("click", () => {
    state.activeStageFilter = null;
    state.activeZoneFilter = null;
    state.activeNodeFilter = null;
    state.userPinnedEvent = false;
    syncFilterUI();
    renderEventFeed(getDisplayedEvents());
    updateTopologyHighlight();
  });

  // Topology Wheel Zoom, Click-Drag Pan & Reset View
  el.topoResetBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    resetTopoView();
  });
  el.treeContainer.addEventListener("wheel", (e) => {
    if (!state.topoBaseVB) return;
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    state.topoZoom = Math.min(2.8, Math.max(0.6, state.topoZoom * factor));
    applyTopoViewBox();
  }, { passive: false });
  el.treeContainer.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || !state.topoBaseVB) return;
    if (e.target.closest("#topoResetBtn")) return;
    state.topoDidDrag = false;
    state.topoDrag = {
      startX: e.clientX,
      startY: e.clientY,
      origPanX: state.topoPanX,
      origPanY: state.topoPanY,
      moved: false,
    };
  });
  window.addEventListener("pointermove", (e) => {
    if (!state.topoDrag || !state.topoBaseVB) return;
    const dx = e.clientX - state.topoDrag.startX;
    const dy = e.clientY - state.topoDrag.startY;
    if (!state.topoDrag.moved && Math.hypot(dx, dy) > 5) {
      state.topoDrag.moved = true;
      state.topoDidDrag = true;
      el.treeContainer.classList.add("panning");
    }
    if (!state.topoDrag.moved) return;
    const rect = el.processTreeSvg.getBoundingClientRect();
    const scaleX = (state.topoBaseVB.w / state.topoZoom) / Math.max(1, rect.width);
    const scaleY = (state.topoBaseVB.h / state.topoZoom) / Math.max(1, rect.height);
    const scale = Math.max(scaleX, scaleY);
    state.topoPanX = state.topoDrag.origPanX - dx * scale;
    state.topoPanY = state.topoDrag.origPanY - dy * scale;
    applyTopoViewBox();
  });
  window.addEventListener("pointerup", () => {
    if (!state.topoDrag) return;
    state.topoDrag = null;
    el.treeContainer.classList.remove("panning");
    if (state.topoDidDrag) {
      setTimeout(() => { state.topoDidDrag = false; }, 0);
    }
  });

  el.searchInput.addEventListener("input", () => { state.searchQuery = el.searchInput.value.trim(); renderEventFeed(getDisplayedEvents()); });

  document.querySelectorAll("#ruleProfileFilters .pill-btn").forEach((pill) => pill.addEventListener("click", () => {
    document.querySelectorAll("#ruleProfileFilters .pill-btn").forEach((p) => p.classList.remove("active"));
    pill.classList.add("active");
    state.ruleProfileFilter = pill.getAttribute("data-rule-profile");
    renderRulesList();
  }));
  el.customRuleForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pattern = el.rulePatternInput.value.trim();
    if (!pattern) return;
    try {
      const res = await fetchJson("/api/rules/add", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: el.ruleNameInput.value.trim(), pattern, syscall: el.ruleSyscallSelect.value, severity: el.ruleSeveritySelect.value, profile: el.ruleProfileSelect.value, mitre_tag: el.ruleMitreInput.value.trim() }) });
      el.customRuleForm.reset();
      showToast(`Added custom rule: ${res.rule.name}`);
      await refreshRules();
    } catch (err) { showToast(`Rule error: ${err.message}`); }
  });

  el.btnPause.addEventListener("click", () => controlProcess("pause"));
  el.btnResume.addEventListener("click", () => controlProcess("resume"));
  el.btnKill.addEventListener("click", () => controlProcess("kill"));
  el.btnExportHtml.addEventListener("click", () => { if (state.activeSessionId) window.open(`/api/sessions/${encodeURIComponent(state.activeSessionId)}/export?format=html`, "_blank"); });
  el.btnExportJson.addEventListener("click", () => { if (state.activeSessionId) window.location.href = `/api/sessions/${encodeURIComponent(state.activeSessionId)}/export?format=json`; });

  el.timelineSlider.addEventListener("input", () => {
    stopReplayTimer();
    const v = Number(el.timelineSlider.value);
    state.replayIndex = v >= state.events.length ? null : v;
    const activeIdx = state.replayIndex === null ? state.events.length - 1 : v - 1;
    const activeEvt = activeIdx >= 0 ? state.events[activeIdx] : null;
    if (activeEvt) {
      state.selectedEventId = activeEvt.id;
      state.selectedPid = activeEvt.pid;
      state.userPinnedEvent = true;
      renderInspector(activeEvt);
      fetchProcessInternals(activeEvt.pid);
    } else {
      state.userPinnedEvent = false;
      state.selectedEventId = null;
      renderInspector(null);
    }
    renderAll();
    if (activeEvt) scrollToEventRow(activeEvt.id);
  });
  el.btnReplayPlay.addEventListener("click", toggleReplay);
  el.btnReturnLive.addEventListener("click", () => {
    stopReplayTimer();
    state.replayIndex = null;
    state.userPinnedEvent = false;
    autoSelectForensicEvent(state.events, { force: true, pin: false });
    renderAll();
  });

  el.rawDrawerToggle.addEventListener("click", () => {
    const isHidden = el.rawKernelDrawer.classList.toggle("hidden");
    el.rawDrawerToggle.setAttribute("aria-expanded", String(!isHidden));
  });
  el.copyRawLogBtn.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(el.rawLogOutput.textContent); showToast("Raw kernel log copied!"); }
    catch { showToast("Select text to copy (clipboard restricted)."); }
  });

  el.freezeKillBtn.addEventListener("click", () => handleFreezeDecision("kill"));
  el.freezeResumeBtn.addEventListener("click", () => handleFreezeDecision("resume"));

  // Boot
  applyTheme(state.theme);
  refreshHealth();
  refreshSessions();
  refreshRules();
  refreshKernelStatus();
  initSocket();
  renderAll();
})();
