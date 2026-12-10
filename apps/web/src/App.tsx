import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  formatHexDump,
  LabInfo,
  LinkSpec,
  NodeSpec,
  PacketTraceResult,
  ParsedPacket,
  SimMetrics,
  TemplateSummary,
  TopologySpec,
} from "./api";

const PALETTE_GROUPS = [
  {
    title: "Endpoints",
    items: [
      { type: "computer", label: "Computer", code: "PC" },
      { type: "server", label: "Server", code: "SRV" },
      { type: "web_server", label: "Web Server", code: "WEB" },
      { type: "database_server", label: "Database", code: "DB" },
      { type: "iot_device", label: "IoT Device", code: "IOT" },
      { type: "container", label: "Container", code: "CTR" },
    ],
  },
  {
    title: "Routing & Switching",
    items: [
      { type: "router", label: "Router", code: "RTR" },
      { type: "switch", label: "L2 Switch", code: "SW" },
      { type: "layer3_switch", label: "L3 Switch", code: "L3S" },
      { type: "load_balancer", label: "Load Balancer", code: "LB" },
      { type: "internet_simulator", label: "Internet Sim", code: "NET" },
    ],
  },
  {
    title: "Security & Services",
    items: [
      { type: "firewall", label: "Firewall", code: "FW" },
      { type: "dns_server", label: "DNS Server", code: "DNS" },
      { type: "dhcp_server", label: "DHCP Server", code: "DHCP" },
      { type: "vpn_gateway", label: "VPN Gateway", code: "VPN" },
      { type: "proxy_server", label: "Proxy Server", code: "PRX" },
      { type: "custom", label: "Custom Node", code: "CUS" },
    ],
  },
];

type OverlayMode = "none" | "health" | "bandwidth" | "latency" | "loss";
type RightTab = "inspector" | "doctor" | "bench" | "chaos";
type BottomTab = "terminal" | "packets" | "events";

interface ContextMenuState {
  x: number;
  y: number;
  kind: "node" | "link";
  id: string;
}

const DEFAULT_CHAOS_YAML = `scenario:
  name: link-impairment-recovery
  duration: 30s
  probe_interval: 5s
  events:
    - at: 5s
      action: set_latency
      link: link-01
      value: 150ms
    - at: 15s
      action: disconnect
      link: link-01
    - at: 20s
      action: reconnect
      link: link-01
    - at: 25s
      action: restore
      link: link-01
  assertions:
    - kind: must_recover_at_end
`;

export function App() {
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [labs, setLabs] = useState<LabInfo[]>([]);
  const [templates, setTemplates] = useState<TemplateSummary[]>([]);
  const [activeLabId, setActiveLabId] = useState<string | null>(null);
  const [labInfo, setLabInfo] = useState<LabInfo | null>(null);
  const [topology, setTopology] = useState<TopologySpec | null>(null);
  const [metrics, setMetrics] = useState<SimMetrics | null>(null);
  const [validation, setValidation] = useState<{ valid: boolean; errors: Array<{ code: string; message: string }>; warnings: Array<{ code: string; message: string }> } | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>("Ready — select or launch a lab");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Canvas interaction state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 40, y: 30 });
  const [gridSnap, setGridSnap] = useState(true);
  const [overlay, setOverlay] = useState<OverlayMode>("latency");
  const [selectedNodes, setSelectedNodes] = useState<string[]>([]);
  const [selectedLinkId, setSelectedLinkId] = useState<string | null>(null);
  const [connectFromNode, setConnectFromNode] = useState<string | null>(null);
  const [draggingNode, setDraggingNode] = useState<{ id: string; startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [panning, setPanning] = useState<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const [clipboardNode, setClipboardNode] = useState<NodeSpec | null>(null);
  const [undoStack, setUndoStack] = useState<TopologySpec[]>([]);
  const [redoStack, setRedoStack] = useState<TopologySpec[]>([]);

  // Packet animation state (strictly from real /trace results)
  const [activeTrace, setActiveTrace] = useState<PacketTraceResult | null>(null);
  const [animStep, setAnimStep] = useState<number>(-1);

  // Panel tabs
  const [rightTab, setRightTab] = useState<RightTab>("inspector");
  const [bottomTab, setBottomTab] = useState<BottomTab>("terminal");

  // Terminal state
  const [termNodeId, setTermNodeId] = useState<string>("");
  const [termInput, setTermInput] = useState<string>("");
  const [termHistory, setTermHistory] = useState<string[]>([]);
  const [termHistIdx, setTermHistIdx] = useState<number>(-1);
  const [termOutput, setTermOutput] = useState<string>("");

  // Packet inspector state
  const [packetFilter, setPacketFilter] = useState<string>("");
  const [packets, setPackets] = useState<ParsedPacket[]>([]);
  const [selectedPacket, setSelectedPacket] = useState<ParsedPacket | null>(null);

  // Events & latency history (strictly from real engine events)
  const [events, setEvents] = useState<Array<{ seq: number; timestamp_us: number; category: string; message: string }>>([]);
  const [latencySeries, setLatencySeries] = useState<Array<{ t: number; ms: number }>>([]);

  // Doctor / Benchmark / Chaos state
  const [diagSrc, setDiagSrc] = useState<string>("");
  const [diagDst, setDiagDst] = useState<string>("");
  const [diagProto, setDiagProto] = useState<string>("icmp");
  const [diagPort, setDiagPort] = useState<string>("");
  const [doctorResult, setDoctorResult] = useState<Record<string, unknown> | null>(null);
  const [benchResult, setBenchResult] = useState<Record<string, unknown> | null>(null);
  const [chaosYaml, setChaosYaml] = useState<string>(DEFAULT_CHAOS_YAML);
  const [chaosResult, setChaosResult] = useState<Record<string, unknown> | null>(null);

  // Live link edit draft
  const [linkDraft, setLinkDraft] = useState<{ bandwidth: string; latency: string; jitter: string; packet_loss: string; mtu: number; up: boolean } | null>(null);
  const [snapshots, setSnapshots] = useState<Array<{ id: string; label: string; virtual_clock_us: number }>>([]);

  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshLists = useCallback(async () => {
    try {
      const [labRes, tplRes] = await Promise.all([api.listLabs(), api.templates()]);
      setLabs(labRes.labs);
      setTemplates(tplRes.templates);
      if (!activeLabId && labRes.labs.length > 0) {
        setActiveLabId(labRes.labs[0].id);
      }
    } catch (e) {
      setErrorMessage(String(e));
    }
  }, [activeLabId]);

  const refreshActiveLab = useCallback(async (labId: string) => {
    try {
      const [data, pktRes, evRes, snapRes] = await Promise.all([
        api.getLab(labId),
        api.queryPackets(labId, packetFilter),
        api.events(labId),
        api.listSnapshots(labId),
      ]);
      setLabInfo(data.info);
      setTopology(data.topology);
      setValidation(data.validation);
      setMetrics(data.metrics);
      setPackets(pktRes.packets);
      setEvents(evRes.events);
      setSnapshots(snapRes.snapshots);
      if (!termNodeId && data.topology.nodes.length > 0) {
        setTermNodeId(data.topology.nodes[0].id);
      }
      if (!diagSrc && data.topology.nodes.length > 0) {
        setDiagSrc(data.topology.nodes[0].id);
      }
      if (!diagDst && data.topology.nodes.length > 1) {
        setDiagDst(data.topology.nodes[data.topology.nodes.length - 1].id);
      }
      setErrorMessage(null);
    } catch (e) {
      setErrorMessage(String(e));
    }
  }, [packetFilter, termNodeId, diagSrc, diagDst]);

  useEffect(() => {
    refreshLists();
  }, [refreshLists]);

  useEffect(() => {
    if (!activeLabId) return;
    refreshActiveLab(activeLabId);

    // Connect live WebSocket stream to backend
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${window.location.host}/api/v1/labs/${encodeURIComponent(activeLabId)}/ws`);
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.event_type === "metrics_snapshot" && parsed.payload) {
          setMetrics(parsed.payload as SimMetrics);
          const links = (parsed.payload as SimMetrics).links ?? [];
          const observed = links
            .filter((l) => l.last_observed_latency_us > 0)
            .map((l) => l.last_observed_latency_us / 1000);
          if (observed.length > 0) {
            const avg = observed.reduce((a, b) => a + b, 0) / observed.length;
            setLatencySeries((prev) => [...prev.slice(-39), { t: Date.now(), ms: avg }]);
          }
        }
      } catch {
        // ignore non-json frames
      }
    };
    return () => ws.close();
  }, [activeLabId, refreshActiveLab]);

  // Animate packet hops when activeTrace changes
  useEffect(() => {
    if (!activeTrace || activeTrace.hops.length === 0) return;
    setAnimStep(0);
    let step = 0;
    const timer = window.setInterval(() => {
      step += 1;
      if (step >= activeTrace.hops.length) {
        window.clearInterval(timer);
        window.setTimeout(() => setAnimStep(-1), 900);
      } else {
        setAnimStep(step);
      }
    }, 420);
    return () => window.clearInterval(timer);
  }, [activeTrace]);

  const pushUndo = (current: TopologySpec | null) => {
    if (!current) return;
    setUndoStack((prev) => [...prev.slice(-19), structuredClone(current)]);
    setRedoStack([]);
  };

  const handleUndo = async () => {
    if (!activeLabId || !topology || undoStack.length === 0) return;
    const prev = undoStack[undoStack.length - 1];
    setRedoStack((r) => [...r, structuredClone(topology)]);
    setUndoStack((u) => u.slice(0, -1));
    await api.putTopology(activeLabId, prev);
    refreshActiveLab(activeLabId);
  };

  const handleRedo = async () => {
    if (!activeLabId || !topology || redoStack.length === 0) return;
    const next = redoStack[redoStack.length - 1];
    setUndoStack((u) => [...u, structuredClone(topology)]);
    setRedoStack((r) => r.slice(0, -1));
    await api.putTopology(activeLabId, next);
    refreshActiveLab(activeLabId);
  };

  // Keyboard shortcuts (Ctrl+Z, Ctrl+Y, Ctrl+C, Ctrl+V, Delete)
  useEffect(() => {
    const onKey = async (e: KeyboardEvent) => {
      if ((e.target as HTMLElement)?.tagName === "INPUT" || (e.target as HTMLElement)?.tagName === "TEXTAREA") {
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") {
        e.preventDefault();
        handleUndo();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "y") {
        e.preventDefault();
        handleRedo();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "c" && selectedNodes.length === 1 && topology) {
        const found = topology.nodes.find((n) => n.id === selectedNodes[0]);
        if (found) setClipboardNode(found);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v" && clipboardNode && activeLabId) {
        pushUndo(topology);
        const copyId = `${clipboardNode.id}-copy-${Math.floor(Math.random() * 90 + 10)}`;
        await api.addNode(activeLabId, {
          id: copyId,
          type: clipboardNode.type,
          position: { x: (clipboardNode.position?.x ?? 200) + 40, y: (clipboardNode.position?.y ?? 200) + 40 },
          interfaces: [{ name: "eth0" }],
        });
        refreshActiveLab(activeLabId);
      } else if (e.key === "Delete" && activeLabId) {
        if (selectedLinkId) {
          pushUndo(topology);
          await api.deleteLink(activeLabId, selectedLinkId);
          setSelectedLinkId(null);
          refreshActiveLab(activeLabId);
        } else if (selectedNodes.length > 0) {
          pushUndo(topology);
          for (const nid of selectedNodes) {
            await api.deleteNode(activeLabId, nid);
          }
          setSelectedNodes([]);
          refreshActiveLab(activeLabId);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const nodeCoords = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    if (!topology) return map;
    topology.nodes.forEach((n, idx) => {
      if (n.position) {
        map.set(n.id, { x: n.position.x, y: n.position.y });
      } else {
        const col = idx % 4;
        const row = Math.floor(idx / 4);
        map.set(n.id, { x: 140 + col * 210, y: 120 + row * 150 });
      }
    });
    return map;
  }, [topology]);

  const handleLaunchTemplate = async (tplName: string) => {
    if (!tplName) return;
    try {
      const info = await api.launchTemplate(tplName);
      setActiveLabId(info.id);
      setStatusMessage(`Launched template '${tplName}' as lab ${info.id}`);
      await refreshLists();
      await refreshActiveLab(info.id);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleCreateBlankLab = async () => {
    try {
      const name = `lab-${Math.floor(Math.random() * 900 + 100)}`;
      const info = await api.createLab({ name, mode: "simulation", seed: 42 });
      setActiveLabId(info.id);
      setStatusMessage(`Created new lab '${info.name}' (${info.id})`);
      await refreshLists();
      await refreshActiveLab(info.id);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleAddNodeAt = async (nodeType: string, x: number, y: number) => {
    if (!activeLabId || !topology) return;
    pushUndo(topology);
    const seq = topology.nodes.length + 1;
    const prefix = nodeType.split("_")[0].slice(0, 4);
    const id = `${prefix}-${seq}`;
    const snapX = gridSnap ? Math.round(x / 20) * 20 : Math.round(x);
    const snapY = gridSnap ? Math.round(y / 20) * 20 : Math.round(y);
    const ifaces = nodeType === "router" || nodeType === "firewall"
      ? [{ name: "eth0", address: `10.0.${seq}.1/24` }, { name: "eth1", address: `10.0.${seq + 10}.1/24` }]
      : [{ name: "eth0", address: `10.0.1.${10 + seq}/24` }];
    try {
      await api.addNode(activeLabId, { id, type: nodeType, position: { x: snapX, y: snapY }, interfaces: ifaces });
      setSelectedNodes([id]);
      setSelectedLinkId(null);
      setStatusMessage(`Added ${nodeType} '${id}'`);
      refreshActiveLab(activeLabId);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleAutoLayout = async () => {
    if (!activeLabId || !topology) return;
    pushUndo(topology);
    const count = topology.nodes.length;
    const radius = Math.max(160, count * 38);
    const cx = 420;
    const cy = 240;
    const updated: TopologySpec = {
      ...topology,
      nodes: topology.nodes.map((n, i) => ({
        ...n,
        position: {
          x: Math.round((cx + radius * Math.cos((2 * Math.PI * i) / Math.max(1, count))) / 20) * 20,
          y: Math.round((cy + radius * Math.sin((2 * Math.PI * i) / Math.max(1, count))) / 20) * 20,
        },
      })),
    };
    await api.putTopology(activeLabId, updated);
    refreshActiveLab(activeLabId);
  };

  const handleConnectPair = async (srcId: string, dstId: string) => {
    if (!activeLabId || !topology || srcId === dstId) return;
    pushUndo(topology);
    const srcNode = topology.nodes.find((n) => n.id === srcId);
    const dstNode = topology.nodes.find((n) => n.id === dstId);
    if (!srcNode || !dstNode) return;
    const used = new Set(topology.links.flatMap((l) => [l.source, l.target]));
    const pickFree = (n: NodeSpec) => n.interfaces.find((i) => !used.has(`${n.id}:${i.name}`))?.name;
    let sIf = pickFree(srcNode);
    let dIf = pickFree(dstNode);
    if (!sIf) {
      sIf = `eth${srcNode.interfaces.length}`;
      await api.patchNode(activeLabId, srcNode.id, { interfaces: [...srcNode.interfaces, { name: sIf, mtu: 1500, enabled: true }] });
    }
    if (!dIf) {
      dIf = `eth${dstNode.interfaces.length}`;
      await api.patchNode(activeLabId, dstNode.id, { interfaces: [...dstNode.interfaces, { name: dIf, mtu: 1500, enabled: true }] });
    }
    const lid = `link-${String(topology.links.length + 1).padStart(2, "0")}`;
    await api.addLink(activeLabId, {
      id: lid,
      source: `${srcId}:${sIf}`,
      target: `${dstId}:${dIf}`,
      bandwidth: "100mbps",
      latency: "10ms",
    });
    setConnectFromNode(null);
    setStatusMessage(`Connected ${srcId}:${sIf} <-> ${dstId}:${dIf} (${lid})`);
    refreshActiveLab(activeLabId);
  };

  const handleSendVisualTrace = async (src?: string, dst?: string) => {
    if (!activeLabId || !topology) return;
    const s = src || diagSrc || topology.nodes[0]?.id;
    const d = dst || diagDst || topology.nodes[topology.nodes.length - 1]?.id;
    if (!s || !d) return;
    try {
      const trace = await api.tracePacket(activeLabId, {
        source_node: s,
        destination: d,
        protocol: diagProto || "icmp",
        dst_port: diagPort ? Number(diagPort) : undefined,
      });
      setActiveTrace(trace);
      setStatusMessage(
        trace.delivered
          ? `Packet delivered ${s} -> ${d} in ${(trace.total_latency_us / 1000).toFixed(2)}ms (${trace.hops.length} hops)`
          : `Packet DROPPED at ${trace.drop_node}: ${trace.drop_detail}`
      );
      refreshActiveLab(activeLabId);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleRunTerminal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeLabId || !termNodeId || !termInput.trim()) return;
    const cmd = termInput.trim();
    setTermHistory((h) => [cmd, ...h.slice(0, 49)]);
    setTermHistIdx(-1);
    setTermInput("");
    try {
      const res = await api.execNode(activeLabId, termNodeId, cmd);
      const block = `[sim:${termNodeId}]$ ${cmd}\n${res.stdout}${res.stderr}(exit ${res.exit_code})\n`;
      setTermOutput((prev) => prev + block);
      refreshActiveLab(activeLabId);
    } catch (err) {
      setTermOutput((prev) => prev + `[sim:${termNodeId}]$ ${cmd}\nERROR: ${String(err)}\n`);
    }
  };

  const selectedNodeObj = useMemo(
    () => (selectedNodes.length === 1 && topology ? topology.nodes.find((n) => n.id === selectedNodes[0]) ?? null : null),
    [selectedNodes, topology]
  );

  const selectedLinkObj = useMemo(
    () => (selectedLinkId && topology ? topology.links.find((l) => l.id === selectedLinkId) ?? null : null),
    [selectedLinkId, topology]
  );

  useEffect(() => {
    if (selectedLinkObj) {
      setLinkDraft({
        bandwidth: selectedLinkObj.bandwidth,
        latency: selectedLinkObj.latency,
        jitter: selectedLinkObj.jitter,
        packet_loss: selectedLinkObj.packet_loss,
        mtu: selectedLinkObj.mtu,
        up: selectedLinkObj.up,
      });
    } else {
      setLinkDraft(null);
    }
  }, [selectedLinkObj]);

  const activeHop = activeTrace && animStep >= 0 ? activeTrace.hops[animStep] : null;

  return (
    <div className="workbench" onClick={() => setContextMenu(null)}>
      {/* TOP TOOLBAR */}
      <header className="topbar">
        <div className="brand mono">
          <svg width="24" height="24" viewBox="0 0 64 64">
            <rect width="64" height="64" rx="12" fill="#0F172A" />
            <path d="M16 48 V16 L48 48 V16" fill="none" stroke="#38BDF8" strokeWidth="5" />
            <circle cx="16" cy="48" r="5" fill="#38BDF8" />
            <circle cx="48" cy="16" r="5" fill="#F8FAFC" />
          </svg>
          NERO WIRE
        </div>

        <select
          className="inp"
          aria-label="Active lab"
          value={activeLabId ?? ""}
          onChange={(e) => setActiveLabId(e.target.value || null)}
        >
          <option value="">-- Select Lab --</option>
          {labs.map((l) => (
            <option key={l.id} value={l.id}>
              {l.name} ({l.id}) [{l.state}]
            </option>
          ))}
        </select>

        <button className="btn" onClick={handleCreateBlankLab}>+ New Lab</button>

        <select
          className="inp"
          aria-label="Launch template"
          defaultValue=""
          onChange={(e) => {
            handleLaunchTemplate(e.target.value);
            e.target.value = "";
          }}
        >
          <option value="">Load Template ({templates.length})...</option>
          {templates.map((t) => (
            <option key={t.name} value={t.name}>
              {t.name} ({t.nodes}N/{t.links}L)
            </option>
          ))}
        </select>

        {activeLabId && (
          <>
            <button className="btn ok" onClick={() => api.startLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Start</button>
            <button className="btn" onClick={() => api.pauseLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Pause</button>
            <button className="btn" onClick={() => api.stepLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Step</button>
            <button className="btn danger" onClick={() => api.stopLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Stop</button>

            <button className="btn primary" onClick={() => handleSendVisualTrace()}>
              Send Packet Trace
            </button>

            <select
              className="inp"
              aria-label="Overlay mode"
              value={overlay}
              onChange={(e) => setOverlay(e.target.value as OverlayMode)}
            >
              <option value="none">Overlay: None</option>
              <option value="health">Overlay: Health</option>
              <option value="bandwidth">Overlay: Bandwidth</option>
              <option value="latency">Overlay: Latency</option>
              <option value="loss">Overlay: Packet Loss</option>
            </select>

            <button className="btn" onClick={handleAutoLayout}>Auto Layout</button>
            <button className="btn" onClick={handleUndo} disabled={undoStack.length === 0}>Undo</button>
            <button className="btn" onClick={handleRedo} disabled={redoStack.length === 0}>Redo</button>

            <button
              className="btn"
              onClick={async () => {
                const snap = await api.createSnapshot(activeLabId, `ui-${new Date().toISOString().slice(11, 19)}`);
                setStatusMessage(`Saved snapshot ${snap.id}`);
                refreshActiveLab(activeLabId);
              }}
            >
              Snapshot
            </button>
            <a className="btn" style={{ textDecoration: "none" }} href={api.reportUrl(activeLabId, "markdown")} target="_blank" rel="noreferrer">
              Export Report
            </a>
          </>
        )}

        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6 }}>
          {labInfo && (
            <span className={`badge ${labInfo.state === "running" ? "ok" : "warn"}`}>
              {labInfo.mode.toUpperCase()} · {labInfo.state.toUpperCase()}
            </span>
          )}
          {validation && (
            <span className={`badge ${validation.valid ? "ok" : "err"}`}>
              {validation.valid ? "VALID" : `${validation.errors.length} ERRORS`}
            </span>
          )}
          <button className="btn" onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}>
            {theme === "dark" ? "Light" : "Dark"}
          </button>
        </div>
      </header>

      {/* MAIN THREE-COLUMN WORKSPACE */}
      <div className="main-area">
        {/* LEFT EQUIPMENT PALETTE */}
        <aside className="sidebar-left">
          <div style={{ fontWeight: 600, marginBottom: 6 }}>Equipment Library</div>
          <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 8 }}>
            Drag onto canvas or click to insert into active lab.
          </div>
          {PALETTE_GROUPS.map((grp) => (
            <div className="palette-group" key={grp.title}>
              <div className="palette-title">{grp.title}</div>
              {grp.items.map((item) => (
                <div
                  key={item.type}
                  className="palette-item"
                  draggable
                  onDragStart={(e) => e.dataTransfer.setData("application/nerowire-node", item.type)}
                  onClick={() => handleAddNodeAt(item.type, 180 + Math.random() * 320, 120 + Math.random() * 200)}
                >
                  <span>{item.label}</span>
                  <span className="badge mono">{item.code}</span>
                </div>
              ))}
            </div>
          ))}
        </aside>

        {/* CENTER INTERACTIVE CANVAS */}
        <main
          className="canvas-wrap"
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const ntype = e.dataTransfer.getData("application/nerowire-node");
            if (!ntype || !svgRef.current) return;
            const rect = svgRef.current.getBoundingClientRect();
            const x = (e.clientX - rect.left - pan.x) / zoom;
            const y = (e.clientY - rect.top - pan.y) / zoom;
            handleAddNodeAt(ntype, x, y);
          }}
        >
          <div className="canvas-hud">
            <button className="btn" onClick={() => setZoom((z) => Math.min(2.5, +(z + 0.15).toFixed(2)))}>+</button>
            <button className="btn" onClick={() => setZoom((z) => Math.max(0.35, +(z - 0.15).toFixed(2)))}>-</button>
            <button className="btn" onClick={() => { setZoom(1); setPan({ x: 40, y: 30 }); }}>Reset View</button>
            <button className="btn" onClick={() => setGridSnap((g) => !g)}>Grid Snap: {gridSnap ? "ON" : "OFF"}</button>
            {connectFromNode && (
              <span className="badge warn">
                Connecting from {connectFromNode} — click target node
                <button className="btn" style={{ marginLeft: 6 }} onClick={() => setConnectFromNode(null)}>Cancel</button>
              </span>
            )}
            {errorMessage && <span className="badge err">{errorMessage}</span>}
          </div>

          {!topology ? (
            <div style={{ display: "grid", placeItems: "center", height: "100%", padding: 32 }}>
              <div className="empty-state" style={{ maxWidth: 460 }}>
                <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 6 }}>No Active Lab Loaded</div>
                <p style={{ margin: "0 0 12px" }}>
                  Create a blank lab or launch one of the 20 verified engineering templates from the top toolbar.
                  All topology state, metrics, packets, and diagnostics come directly from the Nero Wire Rust engine.
                </p>
                <div style={{ display: "flex", gap: 8, justifyContent: "center" }}>
                  <button className="btn primary" onClick={handleCreateBlankLab}>Create New Lab</button>
                  {templates.length > 0 && (
                    <button className="btn" onClick={() => handleLaunchTemplate(templates[0].name)}>
                      Launch {templates[0].name}
                    </button>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <svg
              ref={svgRef}
              width="100%"
              height="100%"
              onWheel={(e) => {
                e.preventDefault();
                const delta = e.deltaY < 0 ? 0.1 : -0.1;
                setZoom((z) => Math.min(2.5, Math.max(0.35, +(z + delta).toFixed(2))));
              }}
              onMouseDown={(e) => {
                if (e.target === svgRef.current) {
                  setSelectedNodes([]);
                  setSelectedLinkId(null);
                  setPanning({ startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y });
                }
              }}
              onMouseMove={(e) => {
                if (panning) {
                  setPan({ x: panning.origX + (e.clientX - panning.startX), y: panning.origY + (e.clientY - panning.startY) });
                } else if (draggingNode && topology) {
                  const dx = (e.clientX - draggingNode.startX) / zoom;
                  const dy = (e.clientY - draggingNode.startY) / zoom;
                  let nx = draggingNode.origX + dx;
                  let ny = draggingNode.origY + dy;
                  if (gridSnap) {
                    nx = Math.round(nx / 20) * 20;
                    ny = Math.round(ny / 20) * 20;
                  }
                  setTopology({
                    ...topology,
                    nodes: topology.nodes.map((n) => (n.id === draggingNode.id ? { ...n, position: { x: nx, y: ny } } : n)),
                  });
                }
              }}
              onMouseUp={async () => {
                setPanning(null);
                if (draggingNode && activeLabId && topology) {
                  const moved = topology.nodes.find((n) => n.id === draggingNode.id);
                  setDraggingNode(null);
                  if (moved?.position) {
                    await api.patchNode(activeLabId, moved.id, { position: moved.position });
                  }
                }
              }}
            >
              <defs>
                <pattern id="nw-grid" width="20" height="20" patternUnits="userSpaceOnUse">
                  <circle cx="1" cy="1" r="1" fill="var(--grid-dot)" />
                </pattern>
              </defs>
              <rect width="100%" height="100%" fill="url(#nw-grid)" pointerEvents="none" />

              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {/* LINKS */}
                {topology.links.map((link) => {
                  const srcId = link.source.split(":")[0];
                  const dstId = link.target.split(":")[0];
                  const p1 = nodeCoords.get(srcId);
                  const p2 = nodeCoords.get(dstId);
                  if (!p1 || !p2) return null;
                  const lm = metrics?.links.find((m) => m.link_id === link.id);
                  const isSelected = selectedLinkId === link.id;
                  const isActiveAnim = activeHop?.link_id === link.id;

                  let stroke = !link.up ? "var(--err)" : isSelected ? "var(--accent)" : "#64748b";
                  if (overlay === "health" && lm) {
                    stroke = !lm.up ? "var(--err)" : lm.configured_loss_percent > 1 ? "var(--warn)" : "var(--ok)";
                  } else if (overlay === "loss" && lm && lm.configured_loss_percent > 0) {
                    stroke = "var(--warn)";
                  }
                  if (isActiveAnim) stroke = "#38bdf8";

                  const mx = (p1.x + p2.x) / 2;
                  const my = (p1.y + p2.y) / 2;
                  let overlayLabel = "";
                  if (overlay === "latency") overlayLabel = `${link.latency}`;
                  else if (overlay === "bandwidth") overlayLabel = `${link.bandwidth}`;
                  else if (overlay === "loss") overlayLabel = `loss ${link.packet_loss}`;
                  else if (overlay === "health") overlayLabel = link.up ? "UP" : "DOWN";

                  return (
                    <g
                      key={link.id}
                      style={{ cursor: "pointer" }}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedLinkId(link.id);
                        setSelectedNodes([]);
                        setRightTab("inspector");
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setSelectedLinkId(link.id);
                        setContextMenu({ x: e.clientX, y: e.clientY, kind: "link", id: link.id });
                      }}
                    >
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke={stroke}
                        strokeWidth={isSelected || isActiveAnim ? 3.5 : 2}
                        strokeDasharray={link.up ? undefined : "6 5"}
                      />
                      {overlayLabel && (
                        <g transform={`translate(${mx}, ${my})`}>
                          <rect x="-36" y="-10" width="72" height="18" rx="3" fill="var(--bg-panel)" stroke="var(--border)" />
                          <text x="0" y="3" textAnchor="middle" fontSize="10" fill="var(--text)" className="mono">
                            {overlayLabel}
                          </text>
                        </g>
                      )}
                      {isActiveAnim && (
                        <circle cx={mx} cy={my} r="7" fill="#38bdf8" stroke="#ffffff" strokeWidth="2" />
                      )}
                    </g>
                  );
                })}

                {/* NODES */}
                {topology.nodes.map((node) => {
                  const pos = nodeCoords.get(node.id) ?? { x: 100, y: 100 };
                  const isSel = selectedNodes.includes(node.id);
                  const isDropNode = activeTrace && !activeTrace.delivered && activeTrace.drop_node === node.id && animStep >= 0;
                  const isActiveHopNode = activeHop?.node_id === node.id;
                  const primaryIp = node.interfaces[0]?.address ?? "";
                  const borderColor = isDropNode
                    ? "var(--err)"
                    : isActiveHopNode
                    ? "#38bdf8"
                    : !node.enabled
                    ? "var(--err)"
                    : isSel
                    ? "var(--accent)"
                    : "var(--border-strong)";

                  return (
                    <g
                      key={node.id}
                      transform={`translate(${pos.x}, ${pos.y})`}
                      style={{ cursor: "grab" }}
                      onMouseDown={(e) => {
                        e.stopPropagation();
                        if (connectFromNode) {
                          handleConnectPair(connectFromNode, node.id);
                          return;
                        }
                        if (e.shiftKey) {
                          setSelectedNodes((prev) => (prev.includes(node.id) ? prev : [...prev, node.id]));
                        } else {
                          setSelectedNodes([node.id]);
                        }
                        setSelectedLinkId(null);
                        setTermNodeId(node.id);
                        setDraggingNode({ id: node.id, startX: e.clientX, startY: e.clientY, origX: pos.x, origY: pos.y });
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setSelectedNodes([node.id]);
                        setContextMenu({ x: e.clientX, y: e.clientY, kind: "node", id: node.id });
                      }}
                    >
                      <rect
                        x="-58"
                        y="-26"
                        width="116"
                        height="52"
                        rx="6"
                        fill="var(--bg-panel)"
                        stroke={borderColor}
                        strokeWidth={isSel || isActiveHopNode || isDropNode ? 2.5 : 1.5}
                      />
                      <circle cx="-46" cy="-14" r="4" fill={node.enabled ? "var(--ok)" : "var(--err)"} />
                      <text x="4" y="-8" textAnchor="middle" fontSize="11" fontWeight="700" fill="var(--text)" className="mono">
                        {node.id}
                      </text>
                      <text x="0" y="6" textAnchor="middle" fontSize="9.5" fill="var(--text-muted)">
                        {node.type}
                      </text>
                      <text x="0" y="19" textAnchor="middle" fontSize="9.5" fill="var(--accent)" className="mono">
                        {primaryIp}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}

          {/* MINIMAP */}
          {topology && topology.nodes.length > 0 && (
            <svg className="minimap" viewBox="0 0 900 560">
              {topology.links.map((l) => {
                const a = nodeCoords.get(l.source.split(":")[0]);
                const b = nodeCoords.get(l.target.split(":")[0]);
                if (!a || !b) return null;
                return <line key={l.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={l.up ? "#64748b" : "#ef4444"} strokeWidth="4" />;
              })}
              {topology.nodes.map((n) => {
                const p = nodeCoords.get(n.id) ?? { x: 100, y: 100 };
                return <circle key={n.id} cx={p.x} cy={p.y} r="12" fill={selectedNodes.includes(n.id) ? "#38bdf8" : "#94a3b8"} />;
              })}
            </svg>
          )}

          {/* CONTEXT MENU */}
          {contextMenu && activeLabId && (
            <div className="context-menu" style={{ left: contextMenu.x, top: contextMenu.y }}>
              {contextMenu.kind === "node" ? (
                <>
                  <button onClick={() => { setTermNodeId(contextMenu.id); setBottomTab("terminal"); }}>Open Node Terminal</button>
                  <button onClick={() => setConnectFromNode(contextMenu.id)}>Connect Link From Here</button>
                  <button onClick={() => handleSendVisualTrace(contextMenu.id)}>Send Packet From Here</button>
                  <button
                    onClick={async () => {
                      const n = topology?.nodes.find((x) => x.id === contextMenu.id);
                      if (n) {
                        await api.patchNode(activeLabId, n.id, { enabled: !n.enabled });
                        refreshActiveLab(activeLabId);
                      }
                    }}
                  >
                    Toggle Node Power
                  </button>
                  <button
                    style={{ color: "var(--err)" }}
                    onClick={async () => {
                      pushUndo(topology);
                      await api.deleteNode(activeLabId, contextMenu.id);
                      setSelectedNodes([]);
                      refreshActiveLab(activeLabId);
                    }}
                  >
                    Delete Node
                  </button>
                </>
              ) : (
                <>
                  <button
                    onClick={async () => {
                      const l = topology?.links.find((x) => x.id === contextMenu.id);
                      if (l) {
                        await api.patchLink(activeLabId, l.id, { up: !l.up });
                        refreshActiveLab(activeLabId);
                      }
                    }}
                  >
                    Toggle Link Up / Down
                  </button>
                  <button
                    style={{ color: "var(--err)" }}
                    onClick={async () => {
                      pushUndo(topology);
                      await api.deleteLink(activeLabId, contextMenu.id);
                      setSelectedLinkId(null);
                      refreshActiveLab(activeLabId);
                    }}
                  >
                    Delete Link
                  </button>
                </>
              )}
            </div>
          )}
        </main>

        {/* RIGHT INSPECTOR / DOCTOR / BENCH / CHAOS */}
        <aside className="sidebar-right">
          <div className="panel-tabs">
            <button className={`tab-btn ${rightTab === "inspector" ? "active" : ""}`} onClick={() => setRightTab("inspector")}>Inspector</button>
            <button className={`tab-btn ${rightTab === "doctor" ? "active" : ""}`} onClick={() => setRightTab("doctor")}>Doctor</button>
            <button className={`tab-btn ${rightTab === "bench" ? "active" : ""}`} onClick={() => setRightTab("bench")}>Benchmark</button>
            <button className={`tab-btn ${rightTab === "chaos" ? "active" : ""}`} onClick={() => setRightTab("chaos")}>Chaos</button>
          </div>

          <div className="panel-body">
            {rightTab === "inspector" && (
              <>
                {selectedNodeObj && activeLabId ? (
                  <div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong className="mono">{selectedNodeObj.id}</strong>
                      <span className="badge">{selectedNodeObj.type}</span>
                    </div>
                    <div style={{ margin: "8px 0", display: "flex", gap: 6 }}>
                      <button className="btn" onClick={() => setConnectFromNode(selectedNodeObj.id)}>Connect Link</button>
                      <button
                        className="btn"
                        onClick={async () => {
                          await api.patchNode(activeLabId, selectedNodeObj.id, { enabled: !selectedNodeObj.enabled });
                          refreshActiveLab(activeLabId);
                        }}
                      >
                        {selectedNodeObj.enabled ? "Power Off" : "Power On"}
                      </button>
                    </div>
                    <div className="section-hdr">Interfaces ({selectedNodeObj.interfaces.length})</div>
                    {selectedNodeObj.interfaces.map((iface) => (
                      <div key={iface.name} className="mono" style={{ fontSize: 11.5, marginBottom: 4 }}>
                        {iface.name}: {iface.address ?? "unassigned"} (MTU {iface.mtu})
                      </div>
                    ))}
                    <div className="section-hdr">Firewall Rules ({selectedNodeObj.firewall_rules.length})</div>
                    {selectedNodeObj.firewall_rules.length === 0 ? (
                      <div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>No node-local firewall rules.</div>
                    ) : (
                      selectedNodeObj.firewall_rules.map((r) => (
                        <div key={r.id} className="mono" style={{ fontSize: 11, marginBottom: 3 }}>
                          [{r.priority}] {r.chain} {r.action.toUpperCase()} {r.protocol} {r.dst_port ? `:${r.dst_port}` : ""} ({r.id})
                        </div>
                      ))
                    )}
                    <div className="section-hdr">Services ({selectedNodeObj.services.length})</div>
                    {selectedNodeObj.services.length === 0 ? (
                      <div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>No services configured.</div>
                    ) : (
                      <pre className="mono" style={{ fontSize: 11, overflow: "auto" }}>
                        {JSON.stringify(selectedNodeObj.services, null, 2)}
                      </pre>
                    )}
                  </div>
                ) : selectedLinkObj && linkDraft && activeLabId ? (
                  <div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                      <strong className="mono">{selectedLinkObj.id}</strong>
                      <span className={`badge ${linkDraft.up ? "ok" : "err"}`}>{linkDraft.up ? "UP" : "DOWN"}</span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 10 }}>
                      {selectedLinkObj.source} &lt;-&gt; {selectedLinkObj.target}
                    </div>
                    <div className="kv-row">
                      <label>Bandwidth</label>
                      <input className="inp mono" value={linkDraft.bandwidth} onChange={(e) => setLinkDraft({ ...linkDraft, bandwidth: e.target.value })} />
                    </div>
                    <div className="kv-row">
                      <label>Latency</label>
                      <input className="inp mono" value={linkDraft.latency} onChange={(e) => setLinkDraft({ ...linkDraft, latency: e.target.value })} />
                    </div>
                    <div className="kv-row">
                      <label>Jitter</label>
                      <input className="inp mono" value={linkDraft.jitter} onChange={(e) => setLinkDraft({ ...linkDraft, jitter: e.target.value })} />
                    </div>
                    <div className="kv-row">
                      <label>Packet Loss</label>
                      <input className="inp mono" value={linkDraft.packet_loss} onChange={(e) => setLinkDraft({ ...linkDraft, packet_loss: e.target.value })} />
                    </div>
                    <div className="kv-row">
                      <label>MTU</label>
                      <input className="inp mono" type="number" value={linkDraft.mtu} onChange={(e) => setLinkDraft({ ...linkDraft, mtu: Number(e.target.value) })} />
                    </div>
                    <div className="kv-row">
                      <label>Link State</label>
                      <label>
                        <input type="checkbox" checked={linkDraft.up} onChange={(e) => setLinkDraft({ ...linkDraft, up: e.target.checked })} /> Connected (UP)
                      </label>
                    </div>
                    <button
                      className="btn primary"
                      style={{ width: "100%", marginTop: 8 }}
                      onClick={async () => {
                        await api.patchLink(activeLabId, selectedLinkObj.id, linkDraft);
                        setStatusMessage(`Applied live link parameters to ${selectedLinkObj.id}`);
                        refreshActiveLab(activeLabId);
                      }}
                    >
                      Apply To Engine
                    </button>
                  </div>
                ) : (
                  <div>
                    <div className="empty-state">Select a node or link on the canvas to inspect or modify live settings.</div>
                    {snapshots.length > 0 && activeLabId && (
                      <>
                        <div className="section-hdr">Snapshots ({snapshots.length})</div>
                        {snapshots.map((s) => (
                          <div key={s.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                            <span className="mono" style={{ fontSize: 11 }}>{s.label} ({s.id})</span>
                            <button className="btn" onClick={() => api.restoreSnapshot(activeLabId, s.id).then(() => refreshActiveLab(activeLabId))}>
                              Restore
                            </button>
                          </div>
                        ))}
                      </>
                    )}
                  </div>
                )}
              </>
            )}

            {rightTab === "doctor" && activeLabId && topology && (
              <div>
                <div className="kv-row">
                  <label>Source</label>
                  <select className="inp" value={diagSrc} onChange={(e) => setDiagSrc(e.target.value)}>
                    {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
                  </select>
                </div>
                <div className="kv-row">
                  <label>Destination</label>
                  <select className="inp" value={diagDst} onChange={(e) => setDiagDst(e.target.value)}>
                    {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
                  </select>
                </div>
                <div className="kv-row">
                  <label>Protocol</label>
                  <select className="inp" value={diagProto} onChange={(e) => setDiagProto(e.target.value)}>
                    <option value="icmp">ICMP</option>
                    <option value="http">HTTP</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="dns">DNS</option>
                  </select>
                </div>
                <div className="kv-row">
                  <label>Dst Port</label>
                  <input className="inp mono" placeholder="optional (e.g. 80)" value={diagPort} onChange={(e) => setDiagPort(e.target.value)} />
                </div>
                <button
                  className="btn primary"
                  style={{ width: "100%", marginBottom: 10 }}
                  onClick={async () => {
                    const res = await api.diagnose(activeLabId, {
                      source_node: diagSrc,
                      destination: diagDst,
                      protocol: diagProto,
                      dst_port: diagPort ? Number(diagPort) : undefined,
                    });
                    setDoctorResult(res);
                    refreshActiveLab(activeLabId);
                  }}
                >
                  Run Network Doctor
                </button>
                {doctorResult ? (
                  <pre className="mono" style={{ fontSize: 11, whiteSpace: "pre-wrap" }}>
                    {JSON.stringify(doctorResult, null, 2)}
                  </pre>
                ) : (
                  <div className="empty-state">Run deterministic diagnostics to inspect drop hops, blocking rules, and alternate paths.</div>
                )}
              </div>
            )}

            {rightTab === "bench" && activeLabId && topology && (
              <div>
                <div className="kv-row">
                  <label>Source</label>
                  <select className="inp" value={diagSrc} onChange={(e) => setDiagSrc(e.target.value)}>
                    {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
                  </select>
                </div>
                <div className="kv-row">
                  <label>Target</label>
                  <select className="inp" value={diagDst} onChange={(e) => setDiagDst(e.target.value)}>
                    {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
                  </select>
                </div>
                <button
                  className="btn primary"
                  style={{ width: "100%", marginBottom: 10 }}
                  onClick={async () => {
                    const res = await api.benchmark(activeLabId, {
                      source_node: diagSrc,
                      target: diagDst,
                      iterations: 25,
                      payload_bytes: 1200,
                    });
                    setBenchResult(res);
                    refreshActiveLab(activeLabId);
                  }}
                >
                  Run Real Benchmark (25 iters)
                </button>
                {benchResult ? (
                  <pre className="mono" style={{ fontSize: 11, whiteSpace: "pre-wrap" }}>
                    {JSON.stringify(benchResult, null, 2)}
                  </pre>
                ) : (
                  <div className="empty-state">No benchmark data yet. Click Run to measure RTT percentiles and throughput.</div>
                )}
              </div>
            )}

            {rightTab === "chaos" && activeLabId && (
              <div>
                <textarea
                  className="inp mono"
                  style={{ width: "100%", height: 180, fontSize: 11 }}
                  value={chaosYaml}
                  onChange={(e) => setChaosYaml(e.target.value)}
                />
                <button
                  className="btn primary"
                  style={{ width: "100%", margin: "6px 0 10px" }}
                  onClick={async () => {
                    const res = await api.chaos(activeLabId, chaosYaml);
                    setChaosResult(res);
                    refreshActiveLab(activeLabId);
                  }}
                >
                  Execute Chaos Scenario
                </button>
                {chaosResult ? (
                  <pre className="mono" style={{ fontSize: 11, whiteSpace: "pre-wrap" }}>
                    {JSON.stringify(chaosResult, null, 2)}
                  </pre>
                ) : (
                  <div className="empty-state">Define a YAML chaos scenario and execute to measure downtime and recovery.</div>
                )}
              </div>
            )}
          </div>
        </aside>
      </div>

      {/* BOTTOM WORKBENCH DOCK */}
      <section className="bottom-dock">
        <div className="dock-tabs">
          <button className={`tab-btn ${bottomTab === "terminal" ? "active" : ""}`} onClick={() => setBottomTab("terminal")}>
            Integrated Terminal
          </button>
          <button className={`tab-btn ${bottomTab === "packets" ? "active" : ""}`} onClick={() => setBottomTab("packets")}>
            Packet Inspector ({packets.length})
          </button>
          <button className={`tab-btn ${bottomTab === "events" ? "active" : ""}`} onClick={() => setBottomTab("events")}>
            Live Telemetry & Events ({events.length})
          </button>
          <span style={{ marginLeft: "auto", fontSize: 11, color: "var(--text-muted)" }} className="mono">
            {statusMessage}
            {metrics ? ` | Clock: ${(metrics.clock.now_us / 1000).toFixed(1)}ms | TX: ${metrics.total_packets_sent} | Deliv: ${metrics.total_packets_delivered} | Drop: ${metrics.total_packets_dropped}` : ""}
          </span>
        </div>

        <div className="dock-body">
          {bottomTab === "terminal" && (
            <div style={{ display: "flex", flexDirection: "column", height: "100%", gap: 6 }}>
              <form onSubmit={handleRunTerminal} style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <span className="badge">SIMULATED CONSOLE (ISOLATED)</span>
                <select className="inp mono" value={termNodeId} onChange={(e) => setTermNodeId(e.target.value)}>
                  {topology?.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
                </select>
                <input
                  className="inp mono"
                  style={{ flex: 1 }}
                  placeholder="Enter command: ping 10.0.2.2 | traceroute server | ip addr | ip route | dig web.local | curl http://server | help"
                  value={termInput}
                  onChange={(e) => setTermInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "ArrowUp" && termHistory.length > 0) {
                      const idx = Math.min(termHistory.length - 1, termHistIdx + 1);
                      setTermHistIdx(idx);
                      setTermInput(termHistory[idx]);
                    } else if (e.key === "ArrowDown" && termHistIdx > 0) {
                      const idx = termHistIdx - 1;
                      setTermHistIdx(idx);
                      setTermInput(termHistory[idx]);
                    }
                  }}
                />
                <button className="btn primary" type="submit">Run</button>
                <button className="btn" type="button" onClick={() => setTermOutput("")}>Clear</button>
              </form>
              <div className="terminal-box mono">
                {termOutput || "Select a node and run commands (e.g. 'help', 'ip addr', 'ping <target>', 'curl http://<server>'). Host OS shell is strictly disabled."}
              </div>
            </div>
          )}

          {bottomTab === "packets" && activeLabId && (
            <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 10, height: "100%" }}>
              <div style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
                <div style={{ display: "flex", gap: 6, marginBottom: 6 }}>
                  <input
                    className="inp mono"
                    style={{ flex: 1 }}
                    placeholder="Filter DSL: ip.src == 10.0.1.2 && protocol == HTTP | packet.size > 64"
                    value={packetFilter}
                    onChange={(e) => setPacketFilter(e.target.value)}
                  />
                  <button className="btn primary" onClick={() => refreshActiveLab(activeLabId)}>Apply Filter</button>
                  <button className="btn" onClick={() => api.startCapture(activeLabId)}>Start</button>
                  <button className="btn" onClick={() => api.stopCapture(activeLabId)}>Stop</button>
                  <a className="btn" style={{ textDecoration: "none" }} href={api.exportPacketsUrl(activeLabId, "pcap")}>PCAP</a>
                  <a className="btn" style={{ textDecoration: "none" }} href={api.exportPacketsUrl(activeLabId, "pcapng")}>PCAPNG</a>
                  <a className="btn" style={{ textDecoration: "none" }} href={api.exportPacketsUrl(activeLabId, "csv")}>CSV</a>
                </div>
                <div style={{ overflow: "auto", flex: 1 }}>
                  {packets.length === 0 ? (
                    <div className="empty-state">No captured packets match current filter. Send traffic or ping between nodes to inspect live frames.</div>
                  ) : (
                    <table className="data-table mono">
                      <thead>
                        <tr>
                          <th>#</th>
                          <th>Time(ms)</th>
                          <th>Node</th>
                          <th>Proto</th>
                          <th>Source</th>
                          <th>Destination</th>
                          <th>Bytes</th>
                          <th>Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {packets.map((p) => (
                          <tr
                            key={p.id}
                            className={selectedPacket?.id === p.id ? "selected" : ""}
                            onClick={() => setSelectedPacket(p)}
                          >
                            <td>{p.id}</td>
                            <td>{(p.timestamp_us / 1000).toFixed(2)}</td>
                            <td>{p.node_id}:{p.interface}</td>
                            <td>{p.protocol}</td>
                            <td>{p.src_ip ?? "-"}{p.src_port ? `:${p.src_port}` : ""}</td>
                            <td>{p.dst_ip ?? "-"}{p.dst_port ? `:${p.dst_port}` : ""}</td>
                            <td>{p.size}</td>
                            <td>{p.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>

              <div style={{ overflow: "auto", borderLeft: "1px solid var(--border)", paddingLeft: 10 }}>
                {selectedPacket ? (
                  <>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>
                      Frame #{selectedPacket.id} — {selectedPacket.protocol} ({selectedPacket.size}B)
                      {selectedPacket.encrypted && <span className="badge warn" style={{ marginLeft: 6 }}>ENCRYPTED PAYLOAD</span>}
                    </div>
                    {selectedPacket.layers.map((layer, idx) => (
                      <div key={idx} style={{ marginBottom: 6 }}>
                        <div style={{ fontWeight: 600, color: "var(--accent)", fontSize: 11.5 }}>{layer.name}</div>
                        {layer.fields.map((f, fi) => (
                          <div key={fi} className="mono" style={{ fontSize: 11, paddingLeft: 8 }}>
                            {f.name}: {f.value}
                          </div>
                        ))}
                      </div>
                    ))}
                    <div className="section-hdr">Hexadecimal View</div>
                    <pre className="mono" style={{ fontSize: 10.5, margin: 0 }}>{formatHexDump(selectedPacket.raw)}</pre>
                  </>
                ) : (
                  <div className="empty-state">Select a captured packet row to inspect its decoded header tree and raw hex bytes.</div>
                )}
              </div>
            </div>
          )}

          {bottomTab === "events" && (
            <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 10, height: "100%" }}>
              <div style={{ overflow: "auto" }}>
                {events.length === 0 ? (
                  <div className="empty-state">No simulation events recorded yet.</div>
                ) : (
                  <table className="data-table mono">
                    <thead>
                      <tr><th>Seq</th><th>Clock(ms)</th><th>Category</th><th>Message</th></tr>
                    </thead>
                    <tbody>
                      {events.slice().reverse().map((ev) => (
                        <tr key={ev.seq}>
                          <td>{ev.seq}</td>
                          <td>{(ev.timestamp_us / 1000).toFixed(2)}</td>
                          <td>{ev.category}</td>
                          <td>{ev.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <div style={{ borderLeft: "1px solid var(--border)", paddingLeft: 10 }}>
                <div style={{ fontWeight: 600, marginBottom: 6 }}>Observed Link Latency Telemetry (ms)</div>
                {latencySeries.length < 2 ? (
                  <div className="empty-state">Awaiting real live link samples from WebSocket telemetry stream.</div>
                ) : (
                  <svg width="100%" height="120" viewBox="0 0 320 120" style={{ background: "var(--bg-elev)", borderRadius: 4 }}>
                    {(() => {
                      const maxVal = Math.max(...latencySeries.map((p) => p.ms), 1);
                      const pts = latencySeries
                        .map((p, i) => `${(i / (latencySeries.length - 1)) * 300 + 10},${105 - (p.ms / maxVal) * 85}`)
                        .join(" ");
                      return (
                        <>
                          <polyline fill="none" stroke="var(--accent)" strokeWidth="2" points={pts} />
                          <text x="10" y="14" fontSize="10" fill="var(--text-muted)" className="mono">
                            peak: {maxVal.toFixed(2)} ms | latest: {latencySeries[latencySeries.length - 1].ms.toFixed(2)} ms
                          </text>
                        </>
                      );
                    })()}
                  </svg>
                )}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
