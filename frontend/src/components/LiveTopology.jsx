import React, { useEffect, useMemo, useRef, useState } from "react";
import { Archive, FileText, Radar } from "lucide-react";
import { cubicPoint, eventResourceId, parentDirOf } from "../lib/telemetry";

function routeEdge(ed, a, b, clearGutterX) {
  if (ed.kind === "hub") {
    const x1 = a.x + a.w;
    const y1 = a.y + a.h / 2;
    const x2 = b.x;
    const y2 = b.y + b.h / 2;
    const midX = (x1 + x2) / 2;
    return {
      d: `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`,
      start: { x: x1, y: y1 },
      end: { x: x2, y: y2 },
      curve: { x1, y1, cx1: midX, cy1: y1, cx2: midX, cy2: y2, x2, y2 },
    };
  }

  if (ed.kind === "proc") {
    const tx = b.x;
    const ty = b.y + b.h / 2;
    if (b.x >= a.x + 20) {
      const sx = a.x + 14;
      const sy = a.y + a.h;
      const r = Math.min(12, Math.max(4, Math.abs(ty - sy) / 2), Math.max(4, tx - sx));
      const dir = ty >= sy ? 1 : -1;
      const d = `M ${sx} ${sy} L ${sx} ${ty - dir * r} Q ${sx} ${ty} ${sx + r} ${ty} L ${tx} ${ty}`;
      return {
        d,
        start: { x: sx, y: sy },
        end: { x: tx, y: ty },
        curve: null,
      };
    }
    // Left-gutter bypass fallback for deeply nested (> depth 3) descendants
    const sx = a.x;
    const sy = a.y + a.h * 0.72;
    const bypassX = Math.min(a.x, b.x) - 16;
    const dir = ty >= sy ? 1 : -1;
    const r = Math.min(10, Math.max(3, Math.abs(ty - sy) / 2));
    const d = `M ${sx} ${sy} L ${bypassX + r} ${sy} Q ${bypassX} ${sy} ${bypassX} ${sy + dir * r} L ${bypassX} ${ty - dir * r} Q ${bypassX} ${ty} ${bypassX + r} ${ty} L ${tx} ${ty}`;
    return {
      d,
      start: { x: sx, y: sy },
      end: { x: tx, y: ty },
      curve: null,
    };
  }

  // Resource edge (file / dir burst / socket): horizontal row exit into open right gutter, then Bézier curve
  const x1 = a.x + a.w;
  const y1 = a.y + a.h / 2;
  const x2 = b.x;
  const y2 = b.y + b.h / 2;
  const gx = Math.max(clearGutterX, x1 + 10);
  const midX = (gx + x2) / 2;
  return {
    d: `M ${x1} ${y1} L ${gx} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`,
    start: { x: x1, y: y1 },
    end: { x: x2, y: y2 },
    curve: { x1: gx, y1, cx1: midX, cy1: y1, cx2: midX, cy2: y2, x2, y2 },
  };
}

function LiveTopology({
  displayedEvents,
  processStates,
  selectedPid,
  selectedEvent,
  userPinnedEvent,
  activeNodeFilter,
  activeSessionId,
  speed,
  theme,
  pcbData,
  onClickHub,
  onClickProcessNode,
  onClickResourceNode,
  onClickEmptyCanvas,
}) {
  const isDark = theme === "dark";
  const canvasRef = useRef(null);
  const svgRef = useRef(null);
  const dragRef = useRef(null);
  const didDragRef = useRef(false);

  const [hoveredId, setHoveredId] = useState(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);

  const reducedMotion =
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const graph = useMemo(() => {
    if (!displayedEvents.length) return null;

    const procMap = new Map();
    const fileGroups = new Map();
    const netNodes = new Map();

    for (const evt of displayedEvents) {
      const pid = Number(evt.pid);
      if (!procMap.has(pid)) {
        procMap.set(pid, {
          id: `p-${pid}`,
          pid,
          ppid: Number(evt.ppid),
          comm: evt.comm || `pid-${pid}`,
          count: 0,
          maxSeverity: "INFO",
        });
      }
      const p = procMap.get(pid);
      p.count += 1;
      if (evt.comm) p.comm = evt.comm;
      if (evt.severity === "CRITICAL") p.maxSeverity = "CRITICAL";
      else if (evt.severity === "WARNING" && p.maxSeverity === "INFO") p.maxSeverity = "WARNING";

      const tgt = String(evt.target || "");
      if (!tgt) continue;
      const isKillEvt = Boolean(evt.in_kernel_killed || evt.block_method === "SIGKILL");
      const isBlockEvt = Boolean(
        evt.blocked_in_kernel ||
        evt.canary_tripped ||
        evt.sensor_tamper ||
        evt.block_method === "SIGSTOP" ||
        evt.block_method === "LSM_EPERM"
      );
      if (evt.category === "network") {
        const nk = `${pid}|${tgt}`;
        if (!netNodes.has(nk)) {
          netNodes.set(nk, {
            pid,
            label: tgt,
            maxSeverity: evt.severity || "WARNING",
            enforcedKill: isKillEvt,
            enforcedBlock: isBlockEvt,
          });
        } else {
          const entry = netNodes.get(nk);
          if (evt.severity === "CRITICAL") entry.maxSeverity = "CRITICAL";
          if (isKillEvt) entry.enforcedKill = true;
          if (isBlockEvt) entry.enforcedBlock = true;
        }
      } else if (evt.category === "file" || evt.category === "delete") {
        const dir = parentDirOf(tgt);
        const gk = `${pid}|${dir}`;
        if (!fileGroups.has(gk)) {
          fileGroups.set(gk, {
            pid,
            dir,
            files: new Set(),
            count: 0,
            maxSeverity: "INFO",
            singlePath: tgt,
            enforcedKill: false,
            enforcedBlock: false,
          });
        }
        const g = fileGroups.get(gk);
        g.files.add(tgt);
        g.count += 1;
        if (evt.severity === "CRITICAL") g.maxSeverity = "CRITICAL";
        else if (evt.severity === "WARNING" && g.maxSeverity === "INFO") g.maxSeverity = "WARNING";
        if (isKillEvt) g.enforcedKill = true;
        if (isBlockEvt) g.enforcedBlock = true;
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
        enforcedKill: g.enforcedKill,
        enforcedBlock: g.enforcedBlock,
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
        enforcedKill: n.enforcedKill,
        enforcedBlock: n.enforcedBlock,
        fromPid: n.pid,
      });
    }
    const hubId = "hub-ebpf";

    // Build parent -> children map and DFS-order processes with lineage depth (cycle-safe)
    const childrenMap = new Map();
    const roots = [];
    for (const p of procMap.values()) {
      if (procMap.has(p.ppid) && p.ppid !== p.pid) {
        if (!childrenMap.has(p.ppid)) childrenMap.set(p.ppid, []);
        childrenMap.get(p.ppid).push(p);
      } else {
        roots.push(p);
      }
    }
    const procs = [];
    const visited = new Set();
    const walk = (node, depth) => {
      if (visited.has(node.pid)) return;
      visited.add(node.pid);
      procs.push({ ...node, depth });
      const kids = childrenMap.get(node.pid) || [];
      kids.sort((a, b) => a.pid - b.pid);
      for (const kid of kids) walk(kid, depth + 1);
    };
    roots.sort((a, b) => a.pid - b.pid);
    for (const root of roots) walk(root, 0);
    // Safety net in case of any disconnected cycle
    for (const p of procMap.values()) {
      if (!visited.has(p.pid)) walk(p, 0);
    }

    const procRowIndex = new Map();
    procs.forEach((p, idx) => procRowIndex.set(p.pid, idx));

    const rank = { CRITICAL: 2, WARNING: 1, INFO: 0 };
    resources.sort((a, b) => (rank[b.severity] || 0) - (rank[a.severity] || 0));
    const visibleResources = resources.slice(0, 7);
    // Group visible resources vertically by their owning process DFS row to minimize edge crossings
    visibleResources.sort((a, b) => {
      const ra = procRowIndex.get(a.fromPid) ?? 999;
      const rb = procRowIndex.get(b.fromPid) ?? 999;
      if (ra !== rb) return ra - rb;
      return (rank[b.severity] || 0) - (rank[a.severity] || 0);
    });

    const edges = [];
    for (const p of procs) {
      if (procMap.has(p.ppid) && p.ppid !== p.pid) {
        edges.push({ from: `p-${p.ppid}`, to: p.id, pid: p.pid, sev: p.maxSeverity, kind: "proc" });
      } else {
        edges.push({ from: hubId, to: p.id, pid: p.pid, sev: p.maxSeverity, kind: "hub" });
      }
    }
    for (const r of visibleResources) {
      edges.push({
        from: `p-${r.fromPid}`,
        to: r.id,
        pid: r.fromPid,
        sev: r.severity,
        kind: r.kind,
        enforcedKill: Boolean(r.enforcedKill),
        enforcedBlock: Boolean(r.enforcedBlock),
      });
    }

    const hubW = 128;
    const hubH = 60;
    const procW = 192;
    const procH = 58;
    const resW = 216;
    const resH = 42;
    const indentStep = 24;
    const baseProcX = hubW + 64;
    const totalRows = Math.max(procs.length, visibleResources.length, 2);
    const rowStep = totalRows >= 6 ? 62 : 76;
    const canvasH = Math.max(240, totalRows * rowStep);

    const coords = new Map();
    coords.set(hubId, { x: 0, y: canvasH / 2 - hubH / 2, w: hubW, h: hubH });
    let maxProcRight = baseProcX + procW;
    procs.forEach((p, i) => {
      const slot = canvasH / Math.max(1, procs.length);
      const px = baseProcX + Math.min(p.depth, 3) * indentStep;
      maxProcRight = Math.max(maxProcRight, px + procW);
      coords.set(p.id, { x: px, y: i * slot + (slot - procH) / 2, w: procW, h: procH });
    });

    const clearGutterX = maxProcRight + 20;
    const resX = clearGutterX + 76;
    visibleResources.forEach((r, i) => {
      const slot = canvasH / Math.max(1, visibleResources.length);
      coords.set(r.id, { x: resX, y: i * slot + (slot - resH) / 2, w: resW, h: resH });
    });

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const rect of coords.values()) {
      minX = Math.min(minX, rect.x);
      minY = Math.min(minY, rect.y);
      maxX = Math.max(maxX, rect.x + rect.w);
      maxY = Math.max(maxY, rect.y + rect.h);
    }
    const padX = 22;
    const padY = 18;
    const baseVB = {
      x: minX - padX,
      y: minY - padY,
      w: (maxX - minX) + padX * 2,
      h: (maxY - minY) + padY * 2,
    };

    return { hubId, procs, visibleResources, edges, coords, baseVB, clearGutterX };
  }, [displayedEvents]);

  const spotlight = useMemo(() => {
    const nodes = new Set();
    const edgeIndices = new Set();
    const focusNodes = new Set();
    if (!graph) return { active: false, nodes, edgeIndices, focusNodes };

    if (hoveredId) {
      nodes.add(hoveredId);
      focusNodes.add(hoveredId);
      graph.edges.forEach((ed, idx) => {
        if (ed.from === hoveredId || ed.to === hoveredId) {
          nodes.add(ed.from);
          nodes.add(ed.to);
          edgeIndices.add(idx);
        }
      });
      return { active: true, nodes, edgeIndices, focusNodes };
    }

    if (userPinnedEvent && selectedEvent) {
      const procId = `p-${Number(selectedEvent.pid)}`;
      const resId = eventResourceId(selectedEvent);
      nodes.add(procId);
      focusNodes.add(procId);
      graph.edges.forEach((ed, idx) => {
        if (resId && ed.from === procId && ed.to === resId) {
          nodes.add(ed.to);
          focusNodes.add(ed.to);
          edgeIndices.add(idx);
        }
        if (ed.to === procId) {
          nodes.add(ed.from);
          edgeIndices.add(idx);
        }
      });
      return { active: true, nodes, edgeIndices, focusNodes };
    }

    if (activeNodeFilter) {
      const targetId = activeNodeFilter.type === "pid" ? `p-${activeNodeFilter.pid}` : activeNodeFilter.id;
      nodes.add(targetId);
      focusNodes.add(targetId);
      graph.edges.forEach((ed, idx) => {
        if (ed.from === targetId || ed.to === targetId) {
          nodes.add(ed.from);
          nodes.add(ed.to);
          edgeIndices.add(idx);
        }
      });
      return { active: true, nodes, edgeIndices, focusNodes };
    }

    return { active: false, nodes, edgeIndices, focusNodes };
  }, [activeNodeFilter, graph, hoveredId, selectedEvent, userPinnedEvent]);

  const viewBoxStr = useMemo(() => {
    if (!graph) return "0 0 640 300";
    const { baseVB } = graph;
    const w = baseVB.w / zoom;
    const h = baseVB.h / zoom;
    const x = baseVB.x + (baseVB.w - w) / 2 + pan.x;
    const y = baseVB.y + (baseVB.h - h) / 2 + pan.y;
    return `${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}`;
  }, [graph, pan.x, pan.y, zoom]);

  const viewModified = Math.abs(zoom - 1) > 0.01 || Math.abs(pan.x) > 1 || Math.abs(pan.y) > 1;

  const badgeCoords = useMemo(() => {
    if (!graph) return new Map();
    const map = new Map();
    const placed = [];
    graph.edges.forEach((ed, idx) => {
      if (!ed.enforcedKill && !ed.enforcedBlock) return;
      if (!ed.from.startsWith("p-") || ed.kind === "proc") return;
      const a = graph.coords.get(ed.from);
      const b = graph.coords.get(ed.to);
      if (!a || !b) return;
      const routed = routeEdge(ed, a, b, graph.clearGutterX);
      if (!routed.curve) return;
      const { x1, y1, cx1, cy1, cx2, cy2, x2, y2 } = routed.curve;
      let pt = cubicPoint(x1, y1, cx1, cy1, cx2, cy2, x2, y2, 0.5);
      for (const t of [0.5, 0.68, 0.32, 0.78, 0.22]) {
        const cand = cubicPoint(x1, y1, cx1, cy1, cx2, cy2, x2, y2, t);
        if (!placed.some((pb) => Math.abs(pb.x - cand.x) < 76 && Math.abs(pb.y - cand.y) < 24)) {
          pt = cand;
          break;
        }
      }
      placed.push(pt);
      map.set(idx, pt);
    });
    return map;
  }, [graph, processStates]);

  const hasGraph = Boolean(graph);
  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return undefined;
    const onWheel = (e) => {
      if (!hasGraph) return;
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      setZoom((z) => Math.min(2.8, Math.max(0.6, z * factor)));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [hasGraph]);

  const handlePointerDown = (e) => {
    if (e.button !== 0 || !graph || e.target.closest("[data-topo-reset]")) return;
    didDragRef.current = false;
    dragRef.current = { startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y, moved: false };
  };

  const handlePointerMove = (e) => {
    if (!dragRef.current || !graph) return;
    const dx = e.clientX - dragRef.current.startX;
    const dy = e.clientY - dragRef.current.startY;
    if (!dragRef.current.moved && Math.hypot(dx, dy) > 5) {
      dragRef.current.moved = true;
      didDragRef.current = true;
      setIsPanning(true);
    }
    if (!dragRef.current.moved || !svgRef.current) return;
    const rect = svgRef.current.getBoundingClientRect();
    const scaleX = (graph.baseVB.w / zoom) / Math.max(1, rect.width);
    const scaleY = (graph.baseVB.h / zoom) / Math.max(1, rect.height);
    const scale = Math.max(scaleX, scaleY);
    setPan({ x: dragRef.current.origX - dx * scale, y: dragRef.current.origY - dy * scale });
  };

  const handlePointerUp = () => {
    if (!dragRef.current) return;
    dragRef.current = null;
    setIsPanning(false);
    if (didDragRef.current) setTimeout(() => { didDragRef.current = false; }, 0);
  };

  const textPrimary = isDark ? "#F4F4F5" : "#0F172A";
  const textMuted = isDark ? "#8A8A95" : "#334155";
  const divider = isDark ? "rgba(255,255,255,0.12)" : "rgba(148,163,184,0.36)";
  const nodeStrokeBase = isDark ? "rgba(255,255,255,0.15)" : "rgba(100,116,139,0.45)";
  const glassFill = isDark ? "url(#glassNodeDark)" : "url(#glassNodeLight)";
  const hubFill = isDark ? "url(#glassHubDark)" : "url(#glassHubLight)";
  const hubStroke = isDark ? "#F59E0B" : "#2563EB";
  const hubSheen = isDark ? "rgba(255,255,255,0.22)" : "rgba(255,255,255,0.95)";

  const stColor = pcbData?.state_code === "T"
    ? "var(--sem-amber)"
    : pcbData?.state_code === "Z"
      ? "var(--sem-crimson)"
      : "var(--sem-emerald)";

  return (
    <section
      data-tour="live-topology"
      className="flex flex-col min-w-0 min-h-0 overflow-hidden h-[520px] lg:h-auto"
      style={{ background: "var(--bg-panel)" }}
    >
      {/* Header + Process Controls */}
      <div
        className="flex-none min-h-[42px] px-4 py-2 flex items-center justify-between gap-2.5 flex-wrap border-b"
        style={{ background: "var(--bg-header)", borderColor: "var(--hairline)" }}
      >
        <div className="inline-flex items-center gap-2">
          <h2 className="m-0 text-[12px] font-semibold uppercase tracking-[0.05em]" style={{ color: "var(--text-primary)" }}>
            Live System Topology
          </h2>
          <span
            className="mono px-2 py-0.5 rounded-full text-[10px]"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
          >
            PID: {selectedPid ?? "—"}
          </span>
        </div>

        <div className="inline-flex items-center gap-1.5">
          <button
            type="button"
            disabled={!activeSessionId}
            onClick={() => activeSessionId && window.open(`/api/sessions/${encodeURIComponent(activeSessionId)}/export?format=html`, "_blank")}
            title="Open print-ready Executive Forensic Report"
            className="inline-flex items-center gap-1 h-[24px] px-2 rounded text-[10.5px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed active:scale-[0.97] transition-transform duration-150"
            style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
          >
            <FileText className="w-3 h-3" />
            Report
          </button>
          <button
            type="button"
            disabled={!activeSessionId}
            onClick={() => activeSessionId && (window.location.href = `/api/sessions/${encodeURIComponent(activeSessionId)}/export?format=json`)}
            title="Download JSON report bundle"
            className="mono inline-flex items-center h-[24px] px-2 rounded text-[10.5px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed active:scale-[0.97] transition-transform duration-150"
            style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
          >
            JSON
          </button>
          <button
            type="button"
            disabled={!activeSessionId}
            onClick={() => activeSessionId && (window.location.href = `/api/sessions/${encodeURIComponent(activeSessionId)}/bundle`)}
            title="Download signed forensic evidence bundle (.zip with SHA-256 manifest)"
            className="inline-flex items-center gap-1 h-[24px] px-2 rounded text-[10.5px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed active:scale-[0.97] transition-transform duration-150"
            style={{ background: "var(--accent-soft)", border: "1px solid var(--accent-border)", color: "var(--accent)" }}
          >
            <Archive className="w-3 h-3" />
            Evidence (.zip)
          </button>
        </div>
      </div>

      {/* Dot-Matrix Radar Canvas + Interactive Animated SVG */}
      <div
        ref={canvasRef}
        className={`topology-well flex-1 min-h-0 overflow-hidden flex items-center justify-center p-3.5 ${isPanning ? "panning" : ""}`}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerLeave={handlePointerUp}
        onClick={(e) => {
          if (didDragRef.current) return;
          if (e.target.closest(".topo-node") || e.target.closest("[data-topo-reset]")) return;
          onClickEmptyCanvas();
        }}
      >
        <div className="radar-bg" aria-hidden="true" />
        {viewModified && (
          <button
            type="button"
            data-topo-reset="1"
            onClick={(e) => {
              e.stopPropagation();
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
            className="mono absolute top-2.5 right-2.5 z-10 h-[24px] px-2.5 rounded text-[10px] font-semibold cursor-pointer"
            style={{
              background: "var(--bg-header)",
              border: "1px solid var(--hairline-strong)",
              color: "var(--text-primary)",
              boxShadow: "var(--specular), 0 4px 12px rgba(0,0,0,0.35)",
            }}
          >
            Reset View
          </button>
        )}

        {!graph ? (
          <div className="relative z-10 flex flex-col items-center justify-center text-center p-6 gap-2">
            <div
              className="w-11 h-11 rounded-full grid place-items-center"
              style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--accent)" }}
            >
              <Radar className="w-5 h-5" />
            </div>
            <h3 className="m-0 text-[13.5px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Kernel hub armed
            </h3>
            <p className="m-0 text-[11.5px] max-w-[300px]" style={{ color: "var(--text-muted)" }}>
              Active processes, aggregated file bursts, and outbound sockets materialize here with live directional flow pulses.
            </p>
          </div>
        ) : (
          <svg
            ref={svgRef}
            className="relative z-10 block w-full h-full"
            viewBox={viewBoxStr}
            preserveAspectRatio="xMidYMid meet"
            role="img"
            aria-label="Interactive live system topology graph"
          >
            <defs>
              <linearGradient id="glassNodeDark" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="rgba(25,27,32,0.95)" />
                <stop offset="100%" stopColor="rgba(18,19,22,0.98)" />
              </linearGradient>
              <linearGradient id="glassHubDark" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="rgba(38,29,18,0.96)" />
                <stop offset="100%" stopColor="rgba(18,19,22,0.98)" />
              </linearGradient>
              <linearGradient id="glassNodeLight" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="rgba(255,255,255,0.98)" />
                <stop offset="100%" stopColor="rgba(240,249,255,0.94)" />
              </linearGradient>
              <linearGradient id="glassHubLight" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="rgba(239,246,255,0.98)" />
                <stop offset="100%" stopColor="rgba(237,233,254,0.95)" />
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
              <filter id="nodeGlowAmber" x="-30%" y="-40%" width="160%" height="190%">
                <feDropShadow dx="0" dy="3" stdDeviation="6" floodColor={isDark ? "#F59E0B" : "#2563EB"} floodOpacity={isDark ? "0.24" : "0.18"} />
              </filter>
              <filter id="nodeGlowEmerald" x="-30%" y="-40%" width="160%" height="190%">
                <feDropShadow dx="0" dy="3" stdDeviation="5" floodColor="#10B981" floodOpacity={isDark ? "0.18" : "0.12"} />
              </filter>
              <filter id="nodeGlowCrimson" x="-30%" y="-40%" width="160%" height="190%">
                <feDropShadow dx="0" dy="3" stdDeviation="6" floodColor="#EF4444" floodOpacity={isDark ? "0.28" : "0.15"} />
              </filter>
            </defs>

            {/* Edges + Animated Data-Flow Pulses + Containment Badges */}
            {graph.edges.map((ed, idx) => {
              const a = graph.coords.get(ed.from);
              const b = graph.coords.get(ed.to);
              if (!a || !b) return null;
              const pathId = `te-${idx}`;
              const routed = routeEdge(ed, a, b, graph.clearGutterX);
              const { d, start, end } = routed;
              const pState = (processStates[ed.pid] || "running").toLowerCase();
              const isFrozen = pState === "paused" || pState === "killed";
              const isEdgeEnforced = Boolean(ed.enforcedKill || ed.enforcedBlock);
              const haltPulse = isFrozen || isEdgeEnforced;
              const dimCls = spotlight.active && !spotlight.edgeIndices.has(idx) ? "dimmed" : "";
              const stroke = ed.enforcedKill || ed.sev === "CRITICAL"
                ? "#EF4444"
                : ed.enforcedBlock || ed.sev === "WARNING" || ed.kind === "net"
                  ? "#F59E0B"
                  : ed.kind === "file"
                    ? "#38BDF8"
                    : "#10B981";
              const glowId = ed.enforcedKill || ed.sev === "CRITICAL"
                ? "glowCrimson"
                : ed.enforcedBlock || ed.sev === "WARNING" || ed.kind === "net"
                  ? "glowAmber"
                  : "glowEmerald";
              const bPt = badgeCoords.get(idx);
              const badgeLabel = ed.enforcedKill ? "BLOCKED" : (pState === "killed" ? "BLOCKED" : "FROZEN");
              const badgeColor = badgeLabel === "BLOCKED" ? "#EF4444" : "#F59E0B";

              return (
                <g key={`${ed.from}-${ed.to}`}>
                  <path
                    id={pathId}
                    className={`topo-edge ${isEdgeEnforced ? "frozen" : ""} ${dimCls}`}
                    d={d}
                    fill="none"
                    stroke={stroke}
                    strokeOpacity={isEdgeEnforced ? 0.62 : 0.36}
                    strokeWidth={ed.sev === "CRITICAL" || isEdgeEnforced ? 1.8 : 1.35}
                    strokeLinejoin="round"
                  />
                  <circle cx={start.x} cy={start.y} r="2.1" fill={stroke} fillOpacity="0.85" className={`topo-edge ${dimCls}`} />
                  <circle cx={end.x} cy={end.y} r="2.1" fill={stroke} fillOpacity="0.85" className={`topo-edge ${dimCls}`} />
                  {!haltPulse && !reducedMotion && (
                    <>
                      <path
                        className={`topo-edge-pulse ${dimCls}`}
                        d={d}
                        fill="none"
                        stroke={stroke}
                        strokeOpacity="0.92"
                        strokeWidth={ed.sev === "CRITICAL" ? 2.1 : 1.7}
                        strokeLinecap="round"
                        style={{ animationDuration: `${(1.35 / speed).toFixed(2)}s` }}
                      />
                      <circle r="2.8" fill={stroke} filter={`url(#${glowId})`} className={dimCls}>
                        <animateMotion dur={`${(1.7 / speed).toFixed(2)}s`} repeatCount="indefinite">
                          <mpath href={`#${pathId}`} />
                        </animateMotion>
                      </circle>
                    </>
                  )}
                  {bPt && (
                    <g className={`barrier-badge ${dimCls}`}>
                      <rect
                        x={bPt.x - 36}
                        y={bPt.y - 10}
                        width="72"
                        height="20"
                        rx="10"
                        fill={isDark ? "#09090B" : "#FFFFFF"}
                        stroke={badgeColor}
                        strokeWidth="1.25"
                      />
                      <circle cx={bPt.x - 24} cy={bPt.y} r="2.6" fill={badgeColor} />
                      <text
                        x={bPt.x + 5}
                        y={bPt.y + 3}
                        textAnchor="middle"
                        fill={badgeColor}
                        fontFamily="JetBrains Mono, monospace"
                        fontSize="8"
                        fontWeight="700"
                        letterSpacing="0.06em"
                      >
                        {badgeLabel}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* eBPF Hub Node */}
            {(() => {
              const hc = graph.coords.get(graph.hubId);
              const dimCls = spotlight.active && !spotlight.nodes.has(graph.hubId) ? "dimmed" : "";
              const spotCls = spotlight.active && spotlight.focusNodes.has(graph.hubId) ? "spotlight" : "";
              return (
                <g
                  className={`topo-node ${dimCls} ${spotCls}`}
                  transform={`translate(${hc.x}, ${hc.y})`}
                  filter="url(#nodeGlowAmber)"
                  onMouseEnter={() => setHoveredId(graph.hubId)}
                  onMouseLeave={() => setHoveredId(null)}
                  onClick={(e) => {
                    if (didDragRef.current) return;
                    e.stopPropagation();
                    onClickHub();
                  }}
                >
                  <title>Click to open eBPF Kernel Inspector</title>
                  <rect className="node-box" width={hc.w} height={hc.h} rx="9" fill={hubFill} stroke={hubStroke} strokeWidth="1.35" />
                  <line x1="10" y1="1.2" x2={hc.w - 10} y2="1.2" stroke={hubSheen} strokeWidth="1" />
                  <circle cx="16" cy="24" r="4" fill={hubStroke} filter="url(#glowAmber)" />
                  <text x="27" y="28" fill={textPrimary} fontFamily="Inter, sans-serif" fontSize="11.5" fontWeight="700">
                    eBPF Hub
                  </text>
                  <text x="16" y="44" fill={textMuted} fontFamily="JetBrains Mono, monospace" fontSize="9.5">
                    10 kernel hooks
                  </text>
                </g>
              );
            })()}

            {/* Process Nodes */}
            {graph.procs.map((p) => {
              const c = graph.coords.get(p.id);
              const pState = (processStates[p.pid] || "running").toLowerCase();
              const sColor = pState === "killed" ? "#EF4444" : pState === "paused" ? "#F59E0B" : "#10B981";
              const sBg = pState === "killed" ? "rgba(239,68,68,0.16)" : pState === "paused" ? "rgba(245,158,11,0.16)" : "rgba(16,185,129,0.14)";
              const borderCol = pState === "killed" || p.maxSeverity === "CRITICAL"
                ? "rgba(239,68,68,0.72)"
                : pState === "paused" ? "rgba(245,158,11,0.72)"
                : nodeStrokeBase;
              const glow = pState === "killed" || p.maxSeverity === "CRITICAL" ? "glowCrimson" : pState === "paused" ? "glowAmber" : "glowEmerald";
              const ambient = pState === "killed" || p.maxSeverity === "CRITICAL" ? "nodeGlowCrimson" : pState === "paused" ? "nodeGlowAmber" : "nodeGlowEmerald";
              const isSel = selectedPid === p.pid && userPinnedEvent;
              const dimCls = spotlight.active && !spotlight.nodes.has(p.id) ? "dimmed" : "";
              const spotCls = spotlight.active && spotlight.focusNodes.has(p.id) ? "spotlight" : "";

              return (
                <g
                  key={p.id}
                  className={`topo-node ${isSel ? "selected" : ""} ${dimCls} ${spotCls}`}
                  transform={`translate(${c.x}, ${c.y})`}
                  filter={`url(#${ambient})`}
                  onMouseEnter={() => setHoveredId(p.id)}
                  onMouseLeave={() => setHoveredId(null)}
                  onClick={(e) => {
                    if (didDragRef.current) return;
                    e.stopPropagation();
                    onClickProcessNode(p.pid);
                  }}
                >
                  <title>{`Click to inspect PID ${p.pid} (/proc PCB) & filter Event Stream`}</title>
                  <rect className="node-box" width={c.w} height={c.h} rx="9" fill={glassFill} stroke={borderCol} strokeWidth="1.2" />
                  <line x1="10" y1="1.2" x2={c.w - 10} y2="1.2" stroke={`rgba(255,255,255,${isDark ? "0.14" : "0"})`} strokeWidth="1" />
                  <circle cx="14" cy="20" r="3.6" fill={sColor} filter={`url(#${glow})`} />
                  <text x="24" y="24" fill={textPrimary} fontFamily="JetBrains Mono, monospace" fontSize="11.5" fontWeight="600">
                    {p.comm.slice(0, 11)}
                  </text>
                  <rect x="122" y="10" width="58" height="19" rx="4" fill={sBg} stroke={sColor} strokeWidth="0.9" />
                  <text x="151" y="22.5" textAnchor="middle" fill={isDark ? sColor : (pState === "killed" ? "#B91C1C" : pState === "paused" ? "#B45309" : "#047857")} fontFamily="JetBrains Mono, monospace" fontSize="8" fontWeight="700" letterSpacing="0.05em">
                    {pState === "killed" ? "KILLED" : pState === "paused" ? "FROZEN" : "RUNNING"}
                  </text>
                  <line x1="12" y1="35" x2={c.w - 12} y2="35" stroke={divider} strokeWidth="1" />
                  <text x="12" y="49" fill={textMuted} fontFamily="JetBrains Mono, monospace" fontSize="10">
                    PID {p.pid}
                  </text>
                  <text x={c.w - 12} y="49" textAnchor="end" fill={textMuted} fontFamily="JetBrains Mono, monospace" fontSize="10">
                    {p.count} evts
                  </text>
                </g>
              );
            })}

            {/* Resource Nodes (FILE / DIR BURST / SOCKET) */}
            {graph.visibleResources.map((r) => {
              const c = graph.coords.get(r.id);
              const isThreatRes = Boolean(r.enforcedKill || r.enforcedBlock || r.severity === "CRITICAL");
              const isWarnRes = !isThreatRes && r.severity === "WARNING";
              const col = isThreatRes
                ? "#DC2626"
                : r.kind === "net"
                  ? (isDark ? "#F59E0B" : "#2563EB")
                  : isWarnRes
                    ? "#F59E0B"
                    : "#38BDF8";
              const tagCol = isThreatRes
                ? (isDark ? "#EF4444" : "#B91C1C")
                : r.kind === "net"
                  ? (isDark ? "#F59E0B" : "#1D4ED8")
                  : isWarnRes
                    ? (isDark ? "#F59E0B" : "#B45309")
                    : (isDark ? "#38BDF8" : "#0369A1");
              const ambient = isThreatRes
                ? "nodeGlowCrimson"
                : (isWarnRes || r.kind === "net" ? "nodeGlowAmber" : "nodeGlowEmerald");
              const tag = r.kind === "net" ? "SOCKET" : r.badgeCount ? "DIR BURST" : "FILE";
              const shortLbl = r.label.length > 26 ? `…${r.label.slice(-25)}` : r.label;
              const dimCls = spotlight.active && !spotlight.nodes.has(r.id) ? "dimmed" : "";
              const spotCls = spotlight.active && spotlight.focusNodes.has(r.id) ? "spotlight" : "";

              return (
                <g
                  key={r.id}
                  className={`topo-node ${dimCls} ${spotCls}`}
                  transform={`translate(${c.x}, ${c.y})`}
                  filter={`url(#${ambient})`}
                  onMouseEnter={() => setHoveredId(r.id)}
                  onMouseLeave={() => setHoveredId(null)}
                  onClick={(e) => {
                    if (didDragRef.current) return;
                    e.stopPropagation();
                    onClickResourceNode(r);
                  }}
                >
                  <title>{`${r.tooltip} · Click to filter Event Stream`}</title>
                  <rect className="node-box" width={c.w} height={c.h} rx="8" fill={glassFill} stroke={col} strokeOpacity={isDark ? "0.74" : "0.62"} strokeWidth="1.2" />
                  <line x1="9" y1="1.2" x2={c.w - 9} y2="1.2" stroke={`rgba(255,255,255,${isDark ? "0.1" : "0.85"})`} strokeWidth="1" />
                  <text x="10" y="16" fill={tagCol} fontFamily="JetBrains Mono, monospace" fontSize="8.2" fontWeight="700" letterSpacing="0.06em">
                    {tag}
                  </text>
                  {r.badgeCount && (
                    <>
                      <rect x={c.w - 60} y="5" width="52" height="15" rx="4" fill={col} />
                      <text x={c.w - 34} y="15.5" textAnchor="middle" fill="#FFFFFF" fontFamily="JetBrains Mono, monospace" fontSize="7.5" fontWeight="700">
                        {r.badgeCount}
                      </text>
                    </>
                  )}
                  <text x="10" y="32" fill={textPrimary} fontFamily="JetBrains Mono, monospace" fontSize="9.5" fontWeight={isDark ? "400" : "500"}>
                    {shortLbl}
                  </text>
                </g>
              );
            })}
          </svg>
        )}
      </div>

      {/* Legend */}
      <div
        className="flex-none flex items-center gap-4 px-4 py-1.5 text-[10.5px] border-t"
        style={{ background: "var(--bg-header)", borderColor: "var(--hairline)", color: "var(--text-muted)" }}
      >
        <span className="inline-flex items-center gap-1.5"><i className="w-1.5 h-1.5 rounded-full bg-[#10B981]" />Running</span>
        <span className="inline-flex items-center gap-1.5"><i className="w-1.5 h-1.5 rounded-full bg-[#F59E0B]" />Frozen</span>
        <span className="inline-flex items-center gap-1.5"><i className="w-1.5 h-1.5 rounded-full bg-[#EF4444]" />Killed / Alert</span>
        <span className="ml-auto text-[10px] hidden sm:inline" style={{ color: "var(--text-dim)" }}>
          Drag to pan, scroll to zoom
        </span>
      </div>

      {/* Balanced Flush Bottom /proc PCB & FD Inspector */}
      <div
        className="flex-none min-h-[176px] max-h-[224px] px-4 py-3 flex flex-col justify-center gap-2.5 border-t overflow-hidden"
        style={{
          background: "var(--bg-inspector)",
          borderColor: "var(--hairline-strong)",
          boxShadow: "var(--specular)",
        }}
      >
        {!pcbData ? (
          <div className="flex flex-col justify-center gap-1 min-h-[100px] text-[12px]" style={{ color: "var(--text-muted)" }}>
            <span className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
              /proc PCB &amp; FD Inspector
            </span>
            <span>Click any process node in the topology to inspect kernel state, RSS memory, threads, and open file descriptors.</span>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-3 gap-1.5">
              {[
                { k: "PID / PPID", v: `${pcbData.pid} / ${pcbData.ppid}` },
                { k: "UID / User", v: `${pcbData.uid} (${pcbData.user})` },
                { k: "Kernel State", v: pcbData.kernel_state, color: stColor },
                { k: "RSS Memory", v: `${pcbData.rss_mb} MB` },
                { k: "Threads", v: String(pcbData.threads) },
                { k: "Open FDs", v: `${pcbData.fd_count} (${pcbData.source === "live_proc" ? "/proc" : "sim"})` },
              ].map((s) => (
                <div
                  key={s.k}
                  className="flex flex-col gap-0.5 min-w-0 px-2.5 py-1 rounded"
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
                >
                  <span className="text-[9.5px] font-bold uppercase tracking-[0.09em]" style={{ color: "var(--text-muted)" }}>
                    {s.k}
                  </span>
                  <span className="mono text-[12px] font-semibold truncate" style={{ color: s.color || "var(--text-primary)" }}>
                    {s.v}
                  </span>
                </div>
              ))}
            </div>
            <div className="flex gap-1.5 flex-wrap max-h-[48px] overflow-y-auto">
              {(pcbData.fds || []).slice(0, 8).map((fd) => (
                <span
                  key={`${fd.fd}-${fd.target}`}
                  title={`fd ${fd.fd}: ${fd.target}`}
                  className="mono px-1.5 py-0.5 rounded text-[10px] max-w-[210px] truncate"
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
                >
                  fd:{fd.fd} {String(fd.target).slice(-22)}
                </span>
              ))}
            </div>
          </>
        )}
      </div>
    </section>
  );
}

export default React.memo(LiveTopology);
