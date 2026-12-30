import { useCallback, useEffect, useMemo, useRef, useState, useTransition } from "react";
import { io } from "socket.io-client";
import { apiFetch, computeKillChain, computeSummary, matchesEventFilters, selectBestEvent } from "../lib/telemetry";

export function useAegisTelemetry() {
  const [, startTransition] = useTransition();

  const [theme, setTheme] = useState(() => localStorage.getItem("xray-theme") || "dark");
  const [activeTab, setActiveTab] = useState("overview");
  const [analyticsSubtab, setAnalyticsSubtab] = useState("charts");

  const [mode, setMode] = useState("mock");
  const [connected, setConnected] = useState(false);
  const [targetMode, setTargetMode] = useState("cmd");
  const [targetInput, setTargetInput] = useState("");
  const [profile, setProfile] = useState("strict");
  const [scenario, setScenario] = useState("credential_stealer");
  const [autoFreeze, setAutoFreeze] = useState(false);
  const [speed, setSpeedState] = useState(1);

  const [activeSessionId, setActiveSessionId] = useState(null);
  const [sessionRunning, setSessionRunning] = useState(false);
  const [sessionsList, setSessionsList] = useState([]);
  const [events, setEvents] = useState([]);
  const [processStates, setProcessStates] = useState({});
  const [pcbData, setPcbData] = useState(null);

  const [selectedPid, setSelectedPid] = useState(null);
  const [selectedEventId, setSelectedEventId] = useState(null);
  const [userPinnedEvent, setUserPinnedEvent] = useState(false);

  const [activeFilter, setActiveFilter] = useState("all");
  const [activeStageFilter, setActiveStageFilter] = useState(null);
  const [activeZoneFilter, setActiveZoneFilter] = useState(null);
  const [activeNodeFilter, setActiveNodeFilter] = useState(null);
  const [searchQuery, setSearchQuery] = useState("");

  const [replayIndex, setReplayIndex] = useState(null);
  const [isReplaying, setIsReplaying] = useState(false);
  const [criticalFlash, setCriticalFlash] = useState(false);

  const [rules, setRules] = useState([]);
  const [ruleProfileFilter, setRuleProfileFilter] = useState("all");
  const [kernelStatus, setKernelStatus] = useState(null);
  const [diffData, setDiffData] = useState(null);

  const [webhookConfig, setWebhookConfig] = useState(null);
  const [activeBaseline, setActiveBaseline] = useState(null);
  const [generatedProfile, setGeneratedProfile] = useState(null);
  const [triageState, setTriageState] = useState({ open: false, loading: false, data: null, error: "" });
  const [benchmarkResult, setBenchmarkResult] = useState(null);
  const [benchmarkRunning, setBenchmarkRunning] = useState(false);

  const [canaryStatus, setCanaryStatus] = useState(null);
  const [watchdogStatus, setWatchdogStatus] = useState(null);
  const [tamperAlert, setTamperAlert] = useState(null);
  const [hostHealth, setHostHealth] = useState(null);

  const [freezeQueue, setFreezeQueue] = useState([]);
  const [activeFreeze, setActiveFreeze] = useState(null);
  const [toast, setToast] = useState("");

  // Refs for race-free, batched high-frequency Socket.IO updates (50ms flush window)
  const activeSessionRef = useRef(null);
  const userPinnedRef = useRef(false);
  const selectedPidRef = useRef(null);
  const selectedEventIdRef = useRef(null);
  const activeTabRef = useRef("monitor");
  const speedRef = useRef(1);
  const socketRef = useRef(null);
  const incomingQueueRef = useRef([]);
  const flushTimerRef = useRef(null);
  const pollTimerRef = useRef(null);
  const replayTimerRef = useRef(null);
  const toastTimerRef = useRef(null);
  const flashTimerRef = useRef(null);

  useEffect(() => { activeSessionRef.current = activeSessionId; }, [activeSessionId]);
  useEffect(() => { userPinnedRef.current = userPinnedEvent; }, [userPinnedEvent]);
  useEffect(() => { selectedPidRef.current = selectedPid; }, [selectedPid]);
  useEffect(() => { selectedEventIdRef.current = selectedEventId; }, [selectedEventId]);
  useEffect(() => { activeTabRef.current = activeTab; }, [activeTab]);
  useEffect(() => { speedRef.current = speed; }, [speed]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("xray-theme", theme);
  }, [theme]);

  const showToast = useCallback((msg) => {
    setToast(msg);
    clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToast(""), 2800);
  }, []);

  const triggerThreatFlash = useCallback(() => {
    setCriticalFlash(true);
    clearTimeout(flashTimerRef.current);
    flashTimerRef.current = setTimeout(() => setCriticalFlash(false), 1200);
  }, []);

  const fetchProcessInternals = useCallback(async (pid, sidOverride = null) => {
    if (!pid) return;
    const sid = sidOverride ?? activeSessionRef.current;
    try {
      const qs = sid ? `?session_id=${encodeURIComponent(sid)}` : "";
      const data = await apiFetch(`/api/process/${pid}/internals${qs}`);
      if (selectedPidRef.current === pid || selectedPidRef.current === null) {
        setPcbData(data);
      }
    } catch {
      // ignore transient error
    }
  }, []);

  const refreshHostHealth = useCallback(async () => {
    try {
      const data = await apiFetch("/api/host/health");
      setHostHealth(data);
    } catch {
      // ignore transient network error
    }
  }, []);

  const refreshHealth = useCallback(async () => {
    try {
      const data = await apiFetch("/api/health");
      setMode(data.mode || "mock");
      setConnected(true);
    } catch {
      setMode("offline");
      setConnected(false);
    }
  }, []);

  const refreshSessions = useCallback(async () => {
    try {
      const data = await apiFetch("/api/sessions");
      setSessionsList(data.sessions || []);
    } catch {
      // ignore
    }
  }, []);

  const refreshRules = useCallback(async () => {
    try {
      const data = await apiFetch("/api/rules");
      setRules(data.rules || []);
    } catch {
      // ignore
    }
  }, []);

  const refreshKernelStatus = useCallback(async () => {
    try {
      const data = await apiFetch("/api/kernel/status");
      setKernelStatus(data);
    } catch {
      // ignore
    }
  }, []);

  const updateKernelConfig = useCallback(
    async ({ filtering_enabled, in_kernel_blocking, in_kernel_kill, ignore_pid } = {}) => {
      const body = {};
      if (filtering_enabled !== undefined) body.filtering_enabled = Boolean(filtering_enabled);
      if (in_kernel_blocking !== undefined) body.in_kernel_blocking = Boolean(in_kernel_blocking);
      if (in_kernel_kill !== undefined) body.in_kernel_kill = Boolean(in_kernel_kill);
      if (ignore_pid !== undefined) body.ignore_pid = Number(ignore_pid);
      const data = await apiFetch("/api/kernel/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      setKernelStatus((prev) => (prev ? { ...prev, ...data } : data));
      await refreshKernelStatus();
      if (filtering_enabled !== undefined) {
        showToast(`In-Kernel Noise Filter ${filtering_enabled ? "enabled" : "disabled"}.`);
      } else if (in_kernel_kill !== undefined) {
        showToast(`In-Kernel Kill (SIGKILL) ${in_kernel_kill ? "armed" : "disabled"}.`);
      } else if (in_kernel_blocking !== undefined) {
        showToast(`In-Kernel Blocking ${in_kernel_blocking ? "enabled" : "disabled"}.`);
      }
      return data;
    },
    [refreshKernelStatus, showToast]
  );

  const runBenchmark = useCallback(
    async (iterations = 50000) => {
      setBenchmarkRunning(true);
      try {
        const res = await apiFetch("/api/benchmark/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ iterations }),
        });
        setBenchmarkResult(res);
        showToast(`Benchmark complete: ${res.summary?.speedup_vs_userspace_x ?? 1}x faster in-kernel.`);
        return res;
      } catch (err) {
        showToast(`Benchmark failed: ${err.message}`);
        return null;
      } finally {
        setBenchmarkRunning(false);
      }
    },
    [showToast]
  );

  const refreshWebhookConfig = useCallback(async () => {
    try {
      const data = await apiFetch("/api/settings/webhook");
      setWebhookConfig(data.webhook || null);
    } catch {
      // ignore
    }
  }, []);

  const saveWebhookConfig = useCallback(
    async ({ url, enabled, cooldown_seconds }) => {
      const body = {};
      if (url !== undefined) body.url = url;
      if (enabled !== undefined) body.enabled = enabled;
      if (cooldown_seconds !== undefined) body.cooldown_seconds = cooldown_seconds;
      const data = await apiFetch("/api/settings/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      setWebhookConfig(data.webhook || null);
      showToast("Webhook settings saved.");
      return data.webhook;
    },
    [showToast]
  );

  const sendTestWebhook = useCallback(async () => {
    const res = await apiFetch("/api/settings/webhook/test", { method: "POST" });
    await refreshWebhookConfig();
    showToast(res.ok ? `Test alert sent (${res.provider}).` : res.message || "Webhook test failed.");
    return res;
  }, [refreshWebhookConfig, showToast]);

  const refreshActiveBaseline = useCallback(async () => {
    try {
      const data = await apiFetch("/api/policies/baseline");
      setActiveBaseline(data.active_baseline || null);
    } catch {
      // ignore
    }
  }, []);

  const refreshCanaries = useCallback(async () => {
    try {
      const data = await apiFetch("/api/canaries");
      setCanaryStatus(data);
    } catch {
      // ignore
    }
  }, []);

  const toggleCanaries = useCallback(
    async (armed) => {
      try {
        const body = armed === undefined ? {} : { armed: Boolean(armed) };
        const data = await apiFetch("/api/canaries/toggle", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        setCanaryStatus(data);
        showToast(`Canary tripwires ${data.armed ? "armed" : "disarmed"}.`);
        return data;
      } catch (err) {
        showToast(`Canary toggle failed: ${err.message}`);
        return null;
      }
    },
    [showToast]
  );

  const simulateCanaryTrip = useCallback(
    async (syscall = "openat") => {
      try {
        const data = await apiFetch("/api/canaries/simulate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ syscall, session_id: activeSessionRef.current || "", auto_freeze: autoFreeze }),
        });
        if (data.canaries) setCanaryStatus(data.canaries);
        if (data.session_id) {
          activeSessionRef.current = data.session_id;
          setActiveSessionId(data.session_id);
          await refreshSessions();
          if (data.event) {
            setEvents((prev) => {
              if (prev.some((e) => e.id === data.event.id)) return prev;
              return [...prev, data.event];
            });
            if (data.event.in_kernel_killed) {
              setProcessStates((prev) => ({ ...prev, [data.event.pid]: "killed" }));
              refreshKernelStatus();
            } else if (data.event.blocked_in_kernel) {
              setProcessStates((prev) => ({ ...prev, [data.event.pid]: "paused" }));
              refreshKernelStatus();
            }
            setSelectedEventId(data.event.id);
            setSelectedPid(data.event.pid);
            setUserPinnedEvent(true);
            fetchProcessInternals(data.event.pid, data.session_id);
          }
        }
        triggerThreatFlash();
        showToast("CANARY TRIPPED — decoy file access intercepted!");
        return data;
      } catch (err) {
        showToast(`Canary simulation failed: ${err.message}`);
        return null;
      }
    },
    [autoFreeze, fetchProcessInternals, refreshKernelStatus, refreshSessions, showToast, triggerThreatFlash]
  );

  const refreshWatchdog = useCallback(async () => {
    try {
      const data = await apiFetch("/api/watchdog/status");
      setWatchdogStatus(data);
      if (data.tamper_detected && data.latest_alert) {
        setTamperAlert(data.latest_alert);
      }
    } catch {
      // ignore
    }
  }, []);

  const simulateTamper = useCallback(
    async (kind = "rules_yaml") => {
      try {
        const data = await apiFetch("/api/watchdog/simulate-tamper", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind, session_id: activeSessionRef.current || "", auto_freeze: autoFreeze }),
        });
        if (data.watchdog) setWatchdogStatus(data.watchdog);
        if (data.alert) {
          setTamperAlert(data.alert);
          if (data.alert.pid) {
            if (data.alert.in_kernel_killed) {
              setProcessStates((prev) => ({ ...prev, [data.alert.pid]: "killed" }));
              refreshKernelStatus();
            } else if (data.alert.blocked_in_kernel) {
              setProcessStates((prev) => ({ ...prev, [data.alert.pid]: "paused" }));
              refreshKernelStatus();
            }
          }
        }
        triggerThreatFlash();
        showToast("CRITICAL: SENSOR TAMPERING detected (T1562.001)!");
        return data;
      } catch (err) {
        showToast(`Tamper simulation failed: ${err.message}`);
        return null;
      }
    },
    [autoFreeze, refreshKernelStatus, showToast, triggerThreatFlash]
  );

  const acknowledgeTamper = useCallback(async () => {
    try {
      const data = await apiFetch("/api/watchdog/ack", { method: "POST" });
      if (data.watchdog) setWatchdogStatus(data.watchdog);
      setTamperAlert(null);
      showToast("Sensor tamper alert dismissed.");
    } catch (err) {
      showToast(`Acknowledge failed: ${err.message}`);
    }
  }, [showToast]);

  const generateBaselineProfile = useCallback(
    async (sessionId) => {
      const sid = sessionId || activeSessionRef.current || "clean-baseline";
      const data = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/generate-profile`, {
        method: "POST",
      });
      setGeneratedProfile(data);
      showToast(`Generated baseline profile: ${data.profile_name}`);
      return data;
    },
    [showToast]
  );

  const applyBaselineProfile = useCallback(
    async (baselineYaml) => {
      const data = await apiFetch("/api/policies/apply-baseline", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseline_yaml: baselineYaml, activate: true }),
      });
      setActiveBaseline(data.active_baseline || null);
      showToast(`Active baseline policy applied: ${data.profile_name}`);
      return data;
    },
    [showToast]
  );

  const runThreatTriage = useCallback(
    async ({ eventId = null, pid = null, event = null, sessionId = null } = {}) => {
      setTriageState({ open: true, loading: true, data: null, error: "" });
      try {
        const res = await apiFetch("/api/triage", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            session_id: sessionId || activeSessionRef.current || "",
            event_id: eventId,
            pid,
            event,
          }),
        });
        setTriageState({ open: true, loading: false, data: res, error: "" });
        return res;
      } catch (err) {
        setTriageState({ open: true, loading: false, data: null, error: err.message });
        return null;
      }
    },
    []
  );

  const closeTriage = useCallback(() => {
    setTriageState((s) => ({ ...s, open: false }));
  }, []);

  const applyRecommendedRuleYaml = useCallback(
    async (ruleYaml) => {
      const res = await apiFetch("/api/rules/apply-yaml", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule_yaml: ruleYaml, persist: false }),
      });
      await refreshRules();
      showToast(`Applied ${res.applied_count || 1} rule(s) live.`);
      return res;
    },
    [refreshRules, showToast]
  );

  const runQuickDiff = useCallback(async () => {
    try {
      const data = await apiFetch("/api/sessions/diff?preset=clean_vs_infected");
      setDiffData(data);
    } catch (err) {
      showToast(`Diff error: ${err.message}`);
    }
  }, [showToast]);

  const runCustomDiff = useCallback(async (baseline, target) => {
    try {
      const data = await apiFetch(
        `/api/sessions/diff?baseline=${encodeURIComponent(baseline || "clean-baseline")}&target=${encodeURIComponent(target || "infected-preset")}`
      );
      setDiffData(data);
    } catch (err) {
      showToast(`Diff error: ${err.message}`);
    }
  }, [showToast]);

  const stopReplay = useCallback(() => {
    if (replayTimerRef.current) {
      clearInterval(replayTimerRef.current);
      replayTimerRef.current = null;
    }
    setIsReplaying(false);
  }, []);

  const flushIncomingEvents = useCallback(() => {
    flushTimerRef.current = null;
    const batch = incomingQueueRef.current.splice(0);
    if (!batch.length) return;

    const currentSid = activeSessionRef.current;
    const relevant = batch.filter((item) => item.session_id === currentSid).map((item) => item.event);
    if (!relevant.length) return;

    const hasCrit = relevant.some((e) => e.severity === "CRITICAL");
    if (hasCrit) triggerThreatFlash();

    startTransition(() => {
      setEvents((prev) => {
        const merged = new Map();
        for (const e of prev) merged.set(e.id, e);
        for (const e of relevant) merged.set(e.id, e);
        const next = Array.from(merged.values()).sort((a, b) => Number(a.id) - Number(b.id));

        if (!userPinnedRef.current && (hasCrit || selectedEventIdRef.current === null)) {
          const best = selectBestEvent(next);
          if (best) {
            setSelectedEventId(best.id);
            setSelectedPid(best.pid);
            fetchProcessInternals(best.pid, currentSid);
          }
        }
        return next;
      });

      setProcessStates((prev) => {
        let changed = false;
        const copy = { ...prev };
        for (const e of relevant) {
          if (e.in_kernel_killed || e.block_method === "SIGKILL") {
            if (copy[e.pid] !== "killed") {
              copy[e.pid] = "killed";
              changed = true;
            }
          } else if (e.blocked_in_kernel || e.block_method === "SIGSTOP") {
            if (copy[e.pid] !== "killed" && copy[e.pid] !== "paused") {
              copy[e.pid] = "paused";
              changed = true;
            }
          } else if (!copy[e.pid]) {
            copy[e.pid] = "running";
            changed = true;
          }
        }
        return changed ? copy : prev;
      });
    });

    if (activeTabRef.current === "kernel") {
      refreshKernelStatus();
    }
  }, [fetchProcessInternals, refreshKernelStatus, startTransition, triggerThreatFlash]);

  const enqueueIncomingEvent = useCallback(
    (msg) => {
      incomingQueueRef.current.push(msg);
      if (!flushTimerRef.current) {
        flushTimerRef.current = setTimeout(flushIncomingEvents, 50);
      }
    },
    [flushIncomingEvents]
  );

  const enqueueFreeze = useCallback(
    (prompt) => {
      triggerThreatFlash();
      setActiveFreeze((cur) => {
        if (!cur) return prompt;
        setFreezeQueue((q) => [...q, prompt]);
        return cur;
      });
    },
    [triggerThreatFlash]
  );

  const startPollingFallback = useCallback(
    (sessionId) => {
      clearInterval(pollTimerRef.current);
      pollTimerRef.current = setInterval(async () => {
        if (activeSessionRef.current !== sessionId) {
          clearInterval(pollTimerRef.current);
          return;
        }
        try {
          const data = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}/events`);
          const nextEvents = data.events || [];
          setEvents(nextEvents);
          setSessionRunning(data.session?.status === "running");
          if (!userPinnedRef.current && nextEvents.length) {
            const best = selectBestEvent(nextEvents);
            if (best) {
              setSelectedEventId(best.id);
              setSelectedPid(best.pid);
              fetchProcessInternals(best.pid, sessionId);
            }
          }
          if (activeTabRef.current === "kernel") refreshKernelStatus();
          if (data.session?.status !== "running") {
            clearInterval(pollTimerRef.current);
            refreshSessions();
          }
        } catch {
          clearInterval(pollTimerRef.current);
        }
      }, 400);
    },
    [fetchProcessInternals, refreshKernelStatus, refreshSessions]
  );

  // Socket.IO connection (same-origin: proxied by Vite in dev, served by Flask in prod)
  useEffect(() => {
    refreshHealth();
    refreshSessions();
    refreshRules();
    refreshKernelStatus();
    refreshWebhookConfig();
    refreshActiveBaseline();
    refreshCanaries();
    refreshWatchdog();
    refreshHostHealth();
    const hostTimer = setInterval(refreshHostHealth, 5000);

    const socket = io({ transports: ["websocket", "polling"] });
    socketRef.current = socket;

    socket.on("connect", () => setConnected(true));
    socket.on("disconnect", () => setConnected(false));
    socket.on("server_status", (info) => {
      setMode(info.mode || "mock");
      setConnected(true);
    });
    socket.on("telemetry_event", (msg) => {
      enqueueIncomingEvent(msg);
    });
    socket.on("FREEZE_PROMPT", (prompt) => {
      if (prompt.session_id && activeSessionRef.current && prompt.session_id !== activeSessionRef.current) return;
      setProcessStates((prev) => ({ ...prev, [prompt.pid]: "paused" }));
      enqueueFreeze(prompt);
    });
    socket.on("process_state", (msg) => {
      if (msg.session_id && activeSessionRef.current && msg.session_id !== activeSessionRef.current) return;
      if (msg.pid != null && msg.state) {
        setProcessStates((prev) => ({ ...prev, [msg.pid]: msg.state }));
        if (Number(msg.pid) === selectedPidRef.current) {
          fetchProcessInternals(Number(msg.pid));
        }
      }
    });
    socket.on("rules_updated", () => refreshRules());
    socket.on("kernel_config_updated", () => refreshKernelStatus());
    socket.on("kernel_stats_updated", (stats) => {
      setKernelStatus((prev) => (prev ? { ...prev, ...stats, ring_buffer: { ...(prev.ring_buffer || {}), ...stats } } : prev));
    });
    socket.on("canaries_updated", (status) => {
      setCanaryStatus(status);
    });
    socket.on("sensor_tamper", (payload) => {
      if (payload?.watchdog) setWatchdogStatus(payload.watchdog);
      if (payload?.alert) setTamperAlert(payload.alert);
      triggerThreatFlash();
      showToast("CRITICAL: SENSOR TAMPERING detected (T1562.001)!");
    });
    socket.on("sensor_tamper_cleared", (status) => {
      setWatchdogStatus(status);
      setTamperAlert(null);
    });
    socket.on("session_completed", (msg) => {
      if (msg.session_id !== activeSessionRef.current) return;
      flushIncomingEvents();
      setSessionRunning(false);
      refreshSessions();
      refreshKernelStatus();
      showToast(`Session ${msg.session_id} ${msg.status}.`);
    });

    return () => {
      clearInterval(hostTimer);
      clearTimeout(flushTimerRef.current);
      clearInterval(pollTimerRef.current);
      clearInterval(replayTimerRef.current);
      clearTimeout(toastTimerRef.current);
      clearTimeout(flashTimerRef.current);
      socket.disconnect();
    };
  }, [
    enqueueFreeze,
    enqueueIncomingEvent,
    fetchProcessInternals,
    flushIncomingEvents,
    refreshCanaries,
    refreshHealth,
    refreshHostHealth,
    refreshKernelStatus,
    refreshRules,
    refreshSessions,
    refreshWatchdog,
    showToast,
    triggerThreatFlash,
  ]);

  const loadSession = useCallback(
    async (sessionId, deepLink = null) => {
      if (!sessionId) return;
      stopReplay();
      incomingQueueRef.current = [];
      try {
        const data = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}/events`);
        const loadedEvents = data.events || [];
        const isRunning = data.session?.status === "running";

        activeSessionRef.current = sessionId;
        setActiveSessionId(sessionId);
        setEvents(loadedEvents);
        setProcessStates({});
        setFreezeQueue([]);
        setActiveFreeze(null);
        setSessionRunning(isRunning);
        setReplayIndex(null);
        setActiveStageFilter(null);
        setActiveNodeFilter(null);
        setActiveZoneFilter(null);

        if (isRunning) {
          try {
            const kern = await apiFetch("/api/kernel/status");
            const nextStates = {};
            for (const tp of kern.tracked_pids || []) {
              if (tp.session_id === sessionId && tp.state && tp.state !== "unknown") {
                nextStates[tp.pid] = tp.state;
              }
            }
            setProcessStates(nextStates);
          } catch {
            // ignore
          }
        }

        let chosen = null;
        let pinned = false;
        if (deepLink?.eventId != null && deepLink.eventId !== "") {
          chosen = loadedEvents.find((e) => Number(e.id) === Number(deepLink.eventId)) || null;
          if (chosen) pinned = true;
        }
        if (!chosen && deepLink?.pid != null && deepLink.pid !== "") {
          const pidEvents = loadedEvents.filter((e) => Number(e.pid) === Number(deepLink.pid));
          if (pidEvents.length) {
            chosen = selectBestEvent(pidEvents);
            pinned = true;
          }
        }
        if (!chosen) {
          chosen = selectBestEvent(loadedEvents);
        }

        setUserPinnedEvent(pinned);
        if (chosen) {
          setSelectedEventId(chosen.id);
          setSelectedPid(chosen.pid);
          fetchProcessInternals(chosen.pid, sessionId);
        } else {
          setSelectedEventId(null);
          setSelectedPid(null);
          setPcbData(null);
        }

        if (deepLink?.autoTriage && (chosen || deepLink.eventId != null || deepLink.pid != null)) {
          runThreatTriage({
            sessionId,
            eventId: chosen?.id ?? (deepLink.eventId ? Number(deepLink.eventId) : null),
            pid: chosen?.pid ?? (deepLink.pid ? Number(deepLink.pid) : null),
            event: chosen,
          });
        }
      } catch (err) {
        showToast(`Load failed: ${err.message}`);
      }
    },
    [fetchProcessInternals, runThreatTriage, showToast, stopReplay]
  );

  const deepLinkAppliedRef = useRef(false);
  useEffect(() => {
    if (deepLinkAppliedRef.current) return;
    deepLinkAppliedRef.current = true;
    const params = new URLSearchParams(window.location.search);
    const sid = params.get("session");
    const eid = params.get("event");
    const pidParam = params.get("pid");
    const triageParam = params.get("triage");
    const autoTriage = triageParam === "1" || triageParam === "true";

    if (!sid && !eid && !pidParam && !autoTriage) return;
    setActiveTab("monitor");
    const dl = {
      eventId: eid ? Number(eid) : null,
      pid: pidParam ? Number(pidParam) : null,
      autoTriage,
    };
    if (sid) {
      loadSession(sid, dl);
      return;
    }
    apiFetch("/api/sessions")
      .then((res) => {
        const newest = (res.sessions || [])[0];
        if (newest?.id) loadSession(newest.id, dl);
      })
      .catch(() => {});
  }, [loadSession]);

  const startSession = useCallback(
    async ({ scenarioOverride = null } = {}) => {
      stopReplay();
      incomingQueueRef.current = [];
      const payload = { profile, auto_freeze: autoFreeze, speed };
      if (scenarioOverride) {
        payload.scenario = scenarioOverride;
        payload.demo = true;
      } else {
        const raw = targetInput.trim();
        if (!raw) {
          showToast("Enter a target command or PID first.");
          return;
        }
        if (targetMode === "pid") {
          const pidNum = Number(raw);
          if (!Number.isInteger(pidNum) || pidNum <= 0) {
            showToast("Enter a valid positive integer PID.");
            return;
          }
          payload.pid = pidNum;
        } else {
          payload.command = raw;
        }
      }

      try {
        setEvents([]);
        setProcessStates({});
        setFreezeQueue([]);
        setActiveFreeze(null);
        setSelectedPid(null);
        setSelectedEventId(null);
        setPcbData(null);
        setUserPinnedEvent(false);
        setReplayIndex(null);
        setActiveZoneFilter(null);
        setActiveStageFilter(null);
        setActiveNodeFilter(null);

        const res = await apiFetch("/api/session/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const newSid = res.session.id;
        activeSessionRef.current = newSid;
        setActiveSessionId(newSid);
        setSessionRunning(true);
        showToast(`Session ${newSid} started (${speed}x)`);

        // Race-free hydration: pull any events emitted before HTTP response completed.
        try {
          const snap = await apiFetch(`/api/sessions/${encodeURIComponent(newSid)}/events`);
          const snapEvents = snap.events || [];
          if (snapEvents.length) {
            setEvents((prev) => {
              const merged = new Map();
              for (const e of snapEvents) merged.set(e.id, e);
              for (const e of prev) merged.set(e.id, e);
              return Array.from(merged.values()).sort((a, b) => Number(a.id) - Number(b.id));
            });
            const best = selectBestEvent(snapEvents);
            if (best && !userPinnedRef.current) {
              setSelectedEventId(best.id);
              setSelectedPid(best.pid);
              fetchProcessInternals(best.pid, newSid);
            }
          }
          setSessionRunning(snap.session?.status === "running");
        } catch {
          // fallback cleanly to live socket / polling
        }

        await refreshSessions();
        if (!socketRef.current || !socketRef.current.connected) {
          startPollingFallback(newSid);
        }
      } catch (err) {
        showToast(`Launch error: ${err.message}`);
      }
    },
    [autoFreeze, fetchProcessInternals, profile, refreshSessions, showToast, speed, startPollingFallback, stopReplay, targetInput, targetMode]
  );

  const controlProcess = useCallback(
    async (action, pidOverride = null, allowRemaining = false) => {
      const pid = pidOverride ?? selectedPidRef.current;
      if (pid === null) return;
      try {
        const res = await apiFetch(`/api/process/${pid}/${action}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: activeSessionRef.current, allow_remaining: allowRemaining }),
        });
        setProcessStates((prev) => ({ ...prev, [pid]: res.state || action }));
        fetchProcessInternals(pid);
        if (activeTabRef.current === "kernel") refreshKernelStatus();
        showToast(`PID ${pid}: ${action.toUpperCase()} (${res.signal || res.state})`);
      } catch (err) {
        showToast(`Control failed: ${err.message}`);
      }
    },
    [fetchProcessInternals, refreshKernelStatus, showToast]
  );

  const handleFreezeDecision = useCallback(
    async (action) => {
      if (!activeFreeze) return;
      const current = activeFreeze;
      await controlProcess(action, current.pid, action === "resume");
      setFreezeQueue((q) => {
        if (!q.length) {
          setActiveFreeze(null);
          return q;
        }
        const [next, ...rest] = q;
        setActiveFreeze(next);
        return rest;
      });
    },
    [activeFreeze, controlProcess]
  );

  const updateAutoFreeze = useCallback(
    async (enabled) => {
      setAutoFreeze(enabled);
      if (activeSessionRef.current) {
        try {
          await apiFetch(`/api/session/${encodeURIComponent(activeSessionRef.current)}/auto-freeze`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled }),
          });
        } catch {
          // ignore
        }
      }
      showToast(`Auto-Freeze Defense ${enabled ? "enabled" : "disabled"}.`);
    },
    [showToast]
  );

  const setPlaybackSpeed = useCallback(
    async (newSpeed) => {
      const s = Number(newSpeed) || 1;
      setSpeedState(s);
      if (activeSessionRef.current && sessionRunning) {
        try {
          await apiFetch(`/api/session/${encodeURIComponent(activeSessionRef.current)}/speed`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ speed: s }),
          });
        } catch {
          // ignore
        }
      }
      if (replayTimerRef.current) {
        stopReplay();
        replayTimerRef.current = setInterval(() => {
          setReplayIndex((idx) => {
            const cur = idx === null ? 0 : idx;
            if (cur >= events.length) {
              stopReplay();
              return null;
            }
            return cur + 1;
          });
        }, Math.round(320 / s));
        setIsReplaying(true);
      }
      showToast(`Playback speed set to ${s}x`);
    },
    [events.length, sessionRunning, showToast, stopReplay]
  );

  const toggleReplay = useCallback(() => {
    if (replayTimerRef.current) {
      stopReplay();
      return;
    }
    if (!events.length) return;
    setIsReplaying(true);
    setReplayIndex((cur) => (cur === null || cur >= events.length ? 0 : cur));
    replayTimerRef.current = setInterval(() => {
      setReplayIndex((cur) => {
        const next = (cur === null ? 0 : cur) + 1;
        if (next >= events.length) {
          stopReplay();
          return null;
        }
        const activeEvt = events[Math.max(0, next - 1)];
        if (activeEvt) {
          setSelectedEventId(activeEvt.id);
          setSelectedPid(activeEvt.pid);
          setUserPinnedEvent(true);
        }
        return next;
      });
    }, Math.round(320 / speedRef.current));
  }, [events, stopReplay]);

  const scrubToIndex = useCallback(
    (rawIdx) => {
      stopReplay();
      const v = Number(rawIdx);
      const nextReplay = v >= events.length ? null : Math.max(0, v);
      setReplayIndex(nextReplay);
      const activeIdx = nextReplay === null ? events.length - 1 : nextReplay - 1;
      const activeEvt = activeIdx >= 0 ? events[activeIdx] : null;
      if (activeEvt) {
        setSelectedEventId(activeEvt.id);
        setSelectedPid(activeEvt.pid);
        setUserPinnedEvent(true);
        if (nextReplay === null) fetchProcessInternals(activeEvt.pid);
      } else {
        setSelectedEventId(null);
        setUserPinnedEvent(false);
      }
    },
    [events, fetchProcessInternals, stopReplay]
  );

  const stepReplayBack = useCallback(() => {
    stopReplay();
    if (!events.length) return;
    const next = replayIndex === null ? Math.max(1, events.length - 1) : Math.max(1, replayIndex - 1);
    setReplayIndex(next);
    const activeEvt = events[next - 1];
    if (activeEvt) {
      setSelectedEventId(activeEvt.id);
      setSelectedPid(activeEvt.pid);
      setUserPinnedEvent(true);
    }
  }, [events, replayIndex, stopReplay]);

  const stepReplayForward = useCallback(() => {
    stopReplay();
    if (!events.length || replayIndex === null) return;
    const next = replayIndex + 1;
    if (next >= events.length) {
      setReplayIndex(null);
      const lastEvt = events[events.length - 1];
      if (lastEvt) {
        setSelectedEventId(lastEvt.id);
        setSelectedPid(lastEvt.pid);
        setUserPinnedEvent(true);
        fetchProcessInternals(lastEvt.pid);
      }
      return;
    }
    setReplayIndex(next);
    const activeEvt = events[next - 1];
    if (activeEvt) {
      setSelectedEventId(activeEvt.id);
      setSelectedPid(activeEvt.pid);
      setUserPinnedEvent(true);
    }
  }, [events, fetchProcessInternals, replayIndex, stopReplay]);

  const returnToLive = useCallback(() => {
    stopReplay();
    setReplayIndex(null);
    setUserPinnedEvent(false);
    const best = selectBestEvent(events);
    if (best) {
      setSelectedEventId(best.id);
      setSelectedPid(best.pid);
      fetchProcessInternals(best.pid);
    }
  }, [events, fetchProcessInternals, stopReplay]);

  const toggleRule = useCallback(
    async (ruleId, enabled) => {
      await apiFetch("/api/rules/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule_id: ruleId, enabled }),
      });
      showToast(`Rule ${enabled ? "enabled" : "disabled"} live.`);
      await refreshRules();
    },
    [refreshRules, showToast]
  );

  const addCustomRule = useCallback(
    async (rulePayload) => {
      const res = await apiFetch("/api/rules/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(rulePayload),
      });
      showToast(`Added custom rule: ${res.rule.name}`);
      await refreshRules();
    },
    [refreshRules, showToast]
  );

  const switchTab = useCallback(
    (tabName) => {
      setActiveTab(tabName);
      if (tabName === "overview") {
        refreshKernelStatus();
        refreshCanaries();
        refreshWatchdog();
        refreshHostHealth();
      }
      if (tabName === "rules") {
        refreshRules();
        refreshCanaries();
      }
      if (tabName === "kernel") {
        refreshKernelStatus();
        refreshWatchdog();
        refreshCanaries();
      }
      if (tabName === "analytics" && analyticsSubtab === "diff") runQuickDiff();
    },
    [analyticsSubtab, refreshCanaries, refreshHostHealth, refreshKernelStatus, refreshRules, refreshWatchdog, runQuickDiff]
  );

  const displayedEvents = useMemo(
    () => (replayIndex === null ? events : events.slice(0, replayIndex)),
    [events, replayIndex]
  );

  const effectiveProcessStates = useMemo(() => {
    const derived = {};
    for (const e of displayedEvents) {
      const pid = Number(e.pid);
      if (!pid) continue;
      if (e.in_kernel_killed || e.block_method === "SIGKILL") derived[pid] = "killed";
      else if ((e.blocked_in_kernel || e.block_method === "SIGSTOP") && derived[pid] !== "killed") derived[pid] = "paused";
      else if (!derived[pid]) derived[pid] = "running";
    }
    if (replayIndex !== null) return derived;
    const merged = { ...derived };
    for (const [k, v] of Object.entries(processStates)) {
      const st = String(v || "").toLowerCase();
      if (merged[k] === "killed" && st === "running") continue;
      merged[k] = st || merged[k] || "running";
    }
    return merged;
  }, [displayedEvents, processStates, replayIndex]);

  const effectivePcbData = useMemo(() => {
    if (replayIndex === null || !selectedPid) return pcbData;
    const pidEvents = displayedEvents.filter((e) => Number(e.pid) === Number(selectedPid));
    if (!pidEvents.length) return null;
    const first = pidEvents[0];
    const st = effectiveProcessStates[selectedPid] || "running";
    const stateCode = st === "killed" ? "Z" : st === "paused" ? "T" : "R";
    const kernelState =
      stateCode === "Z" ? "Z (zombie/killed)" : stateCode === "T" ? "T (stopped)" : "R (running)";
    const fds = [
      { fd: 0, target: "/dev/null" },
      { fd: 1, target: "pipe:[stdout]" },
      { fd: 2, target: "pipe:[stderr]" },
    ];
    const seen = new Set();
    for (const e of pidEvents) {
      if ((e.category === "file" || e.category === "network") && e.target && !seen.has(e.target)) {
        seen.add(e.target);
        fds.push({ fd: fds.length, target: e.category === "network" ? `socket:[${e.target}]` : e.target });
        if (fds.length >= 10) break;
      }
    }
    return {
      pid: Number(selectedPid),
      ppid: Number(first.ppid || 1),
      uid: 1000,
      user: "analyst",
      comm: first.comm || `pid-${selectedPid}`,
      state_code: stateCode,
      kernel_state: kernelState,
      rss_mb: Number((18.4 + pidEvents.length * 1.3).toFixed(1)),
      threads: 1 + (pidEvents.some((e) => e.category === "network") ? 1 : 0),
      fd_count: fds.length,
      fds,
      source: "replay_snapshot",
    };
  }, [displayedEvents, effectiveProcessStates, pcbData, replayIndex, selectedPid]);

  const summary = useMemo(() => computeSummary(displayedEvents), [displayedEvents]);
  const killChain = useMemo(() => computeKillChain(displayedEvents), [displayedEvents]);

  const filteredEvents = useMemo(
    () =>
      displayedEvents.filter((evt) =>
        matchesEventFilters(
          evt,
          { activeFilter, activeZoneFilter, activeStageFilter, activeNodeFilter, searchQuery },
          displayedEvents
        )
      ),
    [displayedEvents, activeFilter, activeZoneFilter, activeStageFilter, activeNodeFilter, searchQuery]
  );

  const selectedEvent = useMemo(
    () => displayedEvents.find((e) => e.id === selectedEventId) || null,
    [displayedEvents, selectedEventId]
  );

  const clearExtraFilters = useCallback(() => {
    setActiveStageFilter(null);
    setActiveZoneFilter(null);
    setActiveNodeFilter(null);
    setUserPinnedEvent(false);
  }, []);

  const selectEventRow = useCallback(
    (evt) => {
      setSelectedEventId(evt.id);
      setSelectedPid(evt.pid);
      setUserPinnedEvent(true);
      fetchProcessInternals(evt.pid);
    },
    [fetchProcessInternals]
  );

  return {
    theme, setTheme,
    activeTab, switchTab,
    analyticsSubtab, setAnalyticsSubtab,
    mode, connected,
    targetMode, setTargetMode,
    targetInput, setTargetInput,
    profile, setProfile,
    scenario, setScenario,
    autoFreeze, updateAutoFreeze,
    speed, setPlaybackSpeed,
    activeSessionId, sessionRunning, sessionsList, loadSession, startSession,
    events, displayedEvents, filteredEvents,
    summary, killChain,
    processStates, effectiveProcessStates, pcbData, effectivePcbData, fetchProcessInternals, controlProcess,
    selectedPid, setSelectedPid,
    selectedEventId, selectedEvent, selectEventRow,
    userPinnedEvent, setUserPinnedEvent,
    activeFilter, setActiveFilter,
    activeStageFilter, setActiveStageFilter,
    activeZoneFilter, setActiveZoneFilter,
    activeNodeFilter, setActiveNodeFilter,
    searchQuery, setSearchQuery,
    clearExtraFilters,
    replayIndex, isReplaying, toggleReplay, stepReplayBack, stepReplayForward, scrubToIndex, returnToLive,
    criticalFlash,
    rules, ruleProfileFilter, setRuleProfileFilter, toggleRule, addCustomRule,
    kernelStatus, refreshKernelStatus, updateKernelConfig,
    benchmarkResult, benchmarkRunning, runBenchmark,
    canaryStatus, refreshCanaries, toggleCanaries, simulateCanaryTrip,
    watchdogStatus, tamperAlert, refreshWatchdog, simulateTamper, acknowledgeTamper,
    hostHealth,
    diffData, runQuickDiff, runCustomDiff,
    webhookConfig, refreshWebhookConfig, saveWebhookConfig, sendTestWebhook,
    activeBaseline, generatedProfile, generateBaselineProfile, applyBaselineProfile,
    triageState, runThreatTriage, closeTriage, applyRecommendedRuleYaml,
    activeFreeze, handleFreezeDecision,
    toast, showToast,
  };
}
