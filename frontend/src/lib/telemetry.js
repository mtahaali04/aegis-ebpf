export const BLAST_ZONES = ["/usr/lib", "/tmp", ".ssh", "/etc", "/app"];

export const KILL_CHAIN_STAGES = [
  { id: 1, num: "01", title: "Execution", hint: "Target PID spawned & tracked" },
  { id: 2, num: "02", title: "Recon", hint: "Sensitive or config paths read" },
  { id: 3, num: "03", title: "Subprocess", hint: "Child execve subprocess activity" },
  { id: 4, num: "04", title: "Impact", hint: "Outbound C2 or deletion burst" },
];

export const STAGE_NAMES = {
  1: "01 Execution",
  2: "02 Recon",
  3: "03 Subprocess",
  4: "04 Impact",
};

export async function apiFetch(url, opts) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

export function formatTime(iso) {
  if (!iso) return "00:00:00.000";
  if (iso.length >= 23 && iso.includes("T")) return iso.slice(11, 23);
  return iso;
}

export function parentDirOf(filePath) {
  const clean = String(filePath || "").replace(/\\/g, "/");
  const idx = clean.lastIndexOf("/");
  return idx > 0 ? clean.slice(0, idx) : clean;
}

export function eventResourceId(evt) {
  const tgt = String(evt.target || "");
  if (!tgt) return null;
  if (evt.category === "network") return `r-net-${Number(evt.pid)}-${tgt}`;
  if (evt.category === "file" || evt.category === "delete") {
    return `r-file-${Number(evt.pid)}-${parentDirOf(tgt)}`;
  }
  return null;
}

export function cubicPoint(x1, y1, cx1, cy1, cx2, cy2, x2, y2, t) {
  const u = 1 - t;
  return {
    x: u * u * u * x1 + 3 * u * u * t * cx1 + 3 * u * t * t * cx2 + t * t * t * x2,
    y: u * u * u * y1 + 3 * u * u * t * cy1 + 3 * u * t * t * cy2 + t * t * t * y2,
  };
}

export function computeSummary(events) {
  let critical = 0;
  let warnings = 0;
  let files = 0;
  let procs = 0;
  let net = 0;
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

export function computeKillChain(events) {
  return {
    1: events.length > 0,
    2: events.some((e) => e.category === "file" && (e.severity === "WARNING" || e.severity === "CRITICAL")),
    3: events.some((e) => e.syscall === "execve"),
    4: events.some((e) => e.category === "network" || (e.category === "delete" && e.severity === "CRITICAL")),
  };
}

export function eventMatchesStage(evt, stage, allEvents) {
  const s = Number(stage);
  if (s === 1) return evt.syscall === "execve" || (allEvents && allEvents.length > 0 && evt.id === allEvents[0].id);
  if (s === 2) return evt.category === "file" && (evt.severity === "WARNING" || evt.severity === "CRITICAL");
  if (s === 3) return evt.syscall === "execve";
  if (s === 4) return evt.category === "network" || (evt.category === "delete" && evt.severity === "CRITICAL");
  return true;
}

export function matchesEventFilters(evt, filters, allEvents) {
  const { activeFilter, activeZoneFilter, activeStageFilter, activeNodeFilter, searchQuery } = filters;

  if (activeFilter === "files" && evt.category !== "file" && evt.category !== "delete") return false;
  if (activeFilter === "processes" && evt.category !== "process") return false;
  if (activeFilter === "network" && evt.category !== "network") return false;
  if (activeFilter === "alerts" && evt.severity !== "WARNING" && evt.severity !== "CRITICAL") return false;

  if (activeZoneFilter) {
    const tgt = String(evt.target || "").toLowerCase();
    if (!tgt.includes(activeZoneFilter.toLowerCase())) return false;
  }

  if (activeStageFilter !== null) {
    if (!eventMatchesStage(evt, activeStageFilter, allEvents)) return false;
  }

  if (activeNodeFilter) {
    if (activeNodeFilter.type === "pid") {
      if (Number(evt.pid) !== activeNodeFilter.pid) return false;
    } else if (activeNodeFilter.type === "resource") {
      if (activeNodeFilter.fromPid != null && Number(evt.pid) !== activeNodeFilter.fromPid) return false;
      const tgt = String(evt.target || "");
      if (activeNodeFilter.kind === "net") {
        if (evt.category !== "network" || tgt !== activeNodeFilter.label) return false;
      } else if (activeNodeFilter.isBurst) {
        if (evt.category !== "file" && evt.category !== "delete") return false;
        if (parentDirOf(tgt) !== activeNodeFilter.dir) return false;
      } else if (tgt !== activeNodeFilter.label) {
        return false;
      }
    }
  }

  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    const hay = `${evt.pid} ${evt.comm} ${evt.syscall} ${evt.target} ${evt.reason} ${evt.rule_matched} ${evt.mitre_tag || ""} ${evt.severity}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }

  return true;
}

export function selectBestEvent(events) {
  if (!events || !events.length) return null;
  for (let i = events.length - 1; i >= 0; i -= 1) {
    if (events[i].severity === "CRITICAL") return events[i];
  }
  for (let i = events.length - 1; i >= 0; i -= 1) {
    if (events[i].severity === "WARNING") return events[i];
  }
  return events[events.length - 1];
}

export function buildExecutionChain(pid, events) {
  const map = new Map();
  for (const e of events) {
    const p = Number(e.pid);
    if (!map.has(p)) map.set(p, { pid: p, ppid: Number(e.ppid), comm: e.comm || `pid-${p}` });
    else if (e.comm) map.get(p).comm = e.comm;
  }
  const chain = [];
  const seen = new Set();
  let cur = Number(pid);
  while (cur && !seen.has(cur) && chain.length < 6) {
    seen.add(cur);
    const info = map.get(cur);
    if (info) {
      chain.unshift(`${info.pid} (${info.comm})`);
      cur = info.ppid;
    } else {
      chain.unshift(`${cur} (host)`);
      break;
    }
  }
  return chain.join(" → ");
}

export function buildRawKernelLines(events) {
  if (!events.length) return "Awaiting kernel trace lines…";
  return events
    .map((e) => {
      const hook =
        e.syscall === "tcp_v4_connect" ? "kprobe:tcp_v4_connect" :
        e.syscall === "openat" ? "sys_enter_openat" :
        e.syscall === "execve" ? "sys_enter_execve" :
        e.syscall === "unlinkat" ? "sys_enter_unlinkat" :
        e.syscall === "memfd_create" ? "sys_enter_memfd_create" :
        e.syscall === "execveat" ? "sys_enter_execveat" :
        e.syscall === "io_uring_submit_req" ? "io_uring_submit_req" : e.syscall;
      const mitre = e.mitre_tag ? ` mitre="${e.mitre_tag}"` : "";
      const blk = e.blocked_in_kernel ? ` blocked_in_kernel=1 method=${e.block_method || "SIGSTOP"}` : "";
      return `[${formatTime(e.timestamp)}] pid=${e.pid} ppid=${e.ppid} comm=${e.comm} hook=${hook} target=${e.target} risk=${e.severity}${mitre}${blk}`;
    })
    .join("\n");
}
