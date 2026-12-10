import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  CaptureStats,
  LabInfo,
  McpActivityEntry,
  McpSessionInfo,
  McpStatusResponse,
  NodeSpec,
  PacketTraceResult,
  ParsedPacket,
  SimEventEntry,
  SimMetrics,
  TemplateSummary,
  TopologySpec,
  wsUrl,
} from "./api";
import { BottomDock, BottomTab } from "./components/BottomDock";
import { DeviceGlyph } from "./components/DeviceGlyph";
import { McpConnectModal } from "./components/McpConnectModal";
import { RightPanels, RightTab } from "./components/RightPanels";
import { CanvasTool, OverlayMode, TopologyCanvas } from "./components/TopologyCanvas";

const PALETTE_GROUPS = [
  {
    title: "Endpoints",
    items: [
      { type: "computer", label: "Workstation", code: "PC" },
      { type: "server", label: "Server", code: "SRV" },
      { type: "web_server", label: "Web Server", code: "WEB" },
      { type: "database_server", label: "Database", code: "DB" },
      { type: "iot_device", label: "IoT Node", code: "IOT" },
      { type: "container", label: "Container", code: "CTR" },
    ],
  },
  {
    title: "Switching & Routing",
    items: [
      { type: "router", label: "Router", code: "RTR" },
      { type: "switch", label: "L2 Switch", code: "SW" },
      { type: "layer3_switch", label: "L3 Switch", code: "L3S" },
      { type: "load_balancer", label: "Load Balancer", code: "LB" },
      { type: "internet_simulator", label: "Internet Sim", code: "WAN" },
    ],
  },
  {
    title: "Security & Core Services",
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

export function App() {
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [labs, setLabs] = useState<LabInfo[]>([]);
  const [templates, setTemplates] = useState<TemplateSummary[]>([]);
  const [activeLabId, setActiveLabId] = useState<string | null>(null);
  const [labInfo, setLabInfo] = useState<LabInfo | null>(null);
  const [topology, setTopology] = useState<TopologySpec | null>(null);
  const [metrics, setMetrics] = useState<SimMetrics | null>(null);
  const [validation, setValidation] = useState<{
    valid: boolean;
    errors: Array<{ code: string; message: string }>;
    warnings: Array<{ code: string; message: string }>;
  } | null>(null);
  const [statusMessage, setStatusMessage] = useState("Ready");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Canvas & editor state
  const [overlay, setOverlay] = useState<OverlayMode>("latency");
  const [tool, setTool] = useState<CanvasTool>("select");
  const [selectedNodes, setSelectedNodes] = useState<string[]>([]);
  const [selectedLinkId, setSelectedLinkId] = useState<string | null>(null);
  const [connectFromNode, setConnectFromNode] = useState<string | null>(null);
  const [clipboardNode, setClipboardNode] = useState<NodeSpec | null>(null);
  const [undoStack, setUndoStack] = useState<TopologySpec[]>([]);
  const [redoStack, setRedoStack] = useState<TopologySpec[]>([]);

  // Live trace animation
  const [activeTrace, setActiveTrace] = useState<PacketTraceResult | null>(null);
  const [animStep, setAnimStep] = useState<number>(-1);

  // Panels
  const [rightTab, setRightTab] = useState<RightTab>("inspector");
  const [bottomTab, setBottomTab] = useState<BottomTab>("terminal");
  const [termNodeId, setTermNodeId] = useState("");
  const [diagSrc, setDiagSrc] = useState("");
  const [diagDst, setDiagDst] = useState("");

  // Capture, events, snapshots
  const [packetFilter, setPacketFilter] = useState("");
  const [packets, setPackets] = useState<ParsedPacket[]>([]);
  const [packetStats, setPacketStats] = useState<CaptureStats | null>(null);
  const [events, setEvents] = useState<SimEventEntry[]>([]);
  const [snapshots, setSnapshots] = useState<Array<{ id: string; label: string; virtual_clock_us: number }>>([]);
  const [latencySeries, setLatencySeries] = useState<Array<{ t: number; ms: number }>>([]);

  // Live MCP Agent connectivity state
  const [mcpModalOpen, setMcpModalOpen] = useState(false);
  const [mcpStatus, setMcpStatus] = useState<McpStatusResponse | null>(null);
  const [mcpSessions, setMcpSessions] = useState<McpSessionInfo[]>([]);
  const [mcpActivity, setMcpActivity] = useState<McpActivityEntry[]>([]);

  const refreshMcpStatus = useCallback(async () => {
    try {
      const st = await api.mcpStatus();
      setMcpStatus(st);
      setMcpSessions(st.active_sessions);
      setMcpActivity(st.recent_activity);
    } catch {
      // ignore if server is restarting
    }
  }, []);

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

  const refreshActiveLab = useCallback(
    async (labId: string) => {
      try {
        const [data, pktRes, pStats, evRes, snapRes] = await Promise.all([
          api.getLab(labId),
          api.queryPackets(labId, packetFilter),
          api.packetStats(labId),
          api.events(labId),
          api.listSnapshots(labId),
        ]);
        setLabInfo(data.info);
        setTopology(data.topology);
        setValidation(data.validation);
        setMetrics(data.metrics);
        setPackets(pktRes.packets);
        setPacketStats(pStats);
        setEvents(evRes.events);
        setSnapshots(snapRes.snapshots);
        if (data.topology.nodes.length > 0) {
          if (!termNodeId || !data.topology.nodes.some((n) => n.id === termNodeId)) {
            setTermNodeId(data.topology.nodes[0].id);
          }
          if (!diagSrc || !data.topology.nodes.some((n) => n.id === diagSrc)) {
            setDiagSrc(data.topology.nodes[0].id);
          }
          if (!diagDst || !data.topology.nodes.some((n) => n.id === diagDst)) {
            setDiagDst(data.topology.nodes[data.topology.nodes.length - 1].id);
          }
        }
        setErrorMessage(null);
      } catch (e) {
        setErrorMessage(String(e));
      }
    },
    [packetFilter, termNodeId, diagSrc, diagDst]
  );

  useEffect(() => {
    refreshLists();
    refreshMcpStatus();
  }, [refreshLists, refreshMcpStatus]);

  // Global live WebSocket bus: syncs AI agent lab creation, UI focus, traces & MCP sessions
  useEffect(() => {
    const ws = new WebSocket(wsUrl("/api/v1/ws"));
    ws.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        if (ev.event_type === "mcp_status_snapshot" && ev.payload) {
          setMcpSessions(ev.payload.active_sessions ?? []);
          setMcpActivity(ev.payload.recent_activity ?? []);
        } else if (ev.event_type === "mcp_session_connected" && ev.payload) {
          const s = ev.payload as McpSessionInfo;
          setMcpSessions((prev) => [s, ...prev.filter((x) => x.session_id !== s.session_id)]);
          setStatusMessage(`MCP Agent connected: ${s.client_name}`);
        } else if (ev.event_type === "mcp_session_disconnected" && ev.payload) {
          const sid = ev.payload.session_id as string;
          setMcpSessions((prev) => prev.filter((x) => x.session_id !== sid));
        } else if (ev.event_type === "mcp_activity" && ev.payload) {
          const a = ev.payload as McpActivityEntry;
          setMcpActivity((prev) => [a, ...prev.slice(0, 49)]);
          setMcpSessions((prev) =>
            prev.map((s) =>
              s.session_id === a.session_id
                ? { ...s, tool_calls: s.tool_calls + 1, last_tool: a.tool_name ?? s.last_tool }
                : s
            )
          );
          if (a.tool_name) {
            setStatusMessage(`MCP [${a.client_name}]: ${a.summary}`);
          }
        } else if (ev.event_type === "lab_created" && ev.payload?.lab_id) {
          const newId = String(ev.payload.lab_id);
          refreshLists();
          setActiveLabId((cur) => cur ?? newId);
          setStatusMessage(`MCP [${ev.payload.client ?? "agent"}] created lab '${newId}'`);
        } else if (ev.event_type === "ui_focus_lab" && ev.payload?.lab_id) {
          setActiveLabId(String(ev.payload.lab_id));
          setActiveTrace(null);
        } else if (ev.event_type === "ui_focus_node" && ev.payload?.node_id) {
          if (ev.payload.lab_id) setActiveLabId(String(ev.payload.lab_id));
          const nid = String(ev.payload.node_id);
          setSelectedNodes([nid]);
          setTermNodeId(nid);
          const panel = ev.payload.panel as string | undefined;
          if (panel === "terminal") setBottomTab("terminal");
          else if (panel === "benchmark") setRightTab("bench");
          else if (panel === "inspector" || panel === "doctor" || panel === "chaos") {
            setRightTab(panel);
          }
        }
      } catch {
        // ignore malformed frames
      }
    };
    return () => ws.close();
  }, [refreshLists]);

  useEffect(() => {
    if (!activeLabId) return;
    refreshActiveLab(activeLabId);

    const ws = new WebSocket(wsUrl(`/api/v1/labs/${encodeURIComponent(activeLabId)}/ws`));
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.event_type === "metrics_snapshot" && parsed.payload) {
          const m = parsed.payload as SimMetrics;
          setMetrics(m);
          const observed = (m.links ?? [])
            .filter((l) => l.last_observed_latency_us > 0)
            .map((l) => l.last_observed_latency_us / 1000);
          if (observed.length > 0) {
            const avg = observed.reduce((a, b) => a + b, 0) / observed.length;
            setLatencySeries((prev) => [...prev.slice(-39), { t: Date.now(), ms: avg }]);
          }
        } else if (parsed.event_type === "packet_traced" && parsed.payload) {
          setActiveTrace(parsed.payload as PacketTraceResult);
        } else if (
          parsed.event_type === "mcp_mutation" ||
          parsed.event_type === "topology_updated" ||
          parsed.event_type === "link_updated" ||
          parsed.event_type === "node_added" ||
          parsed.event_type === "node_removed"
        ) {
          refreshActiveLab(activeLabId);
        }
      } catch {
        // ignore malformed frames
      }
    };
    return () => ws.close();
  }, [activeLabId, refreshActiveLab]);

  useEffect(() => {
    if (!activeTrace || activeTrace.hops.length === 0) return;
    setAnimStep(0);
    let step = 0;
    const timer = window.setInterval(() => {
      step += 1;
      if (step >= activeTrace.hops.length) {
        window.clearInterval(timer);
        window.setTimeout(() => setAnimStep(-1), 950);
      } else {
        setAnimStep(step);
      }
    }, 380);
    return () => window.clearInterval(timer);
  }, [activeTrace]);

  const pushUndo = (curr: TopologySpec | null) => {
    if (!curr) return;
    setUndoStack((prev) => [...prev.slice(-19), structuredClone(curr)]);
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

  useEffect(() => {
    const onKey = async (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "Escape") {
        setConnectFromNode(null);
        setTool("select");
      } else if (e.key.toLowerCase() === "v" && !e.ctrlKey && !e.metaKey) {
        setTool("select");
        setConnectFromNode(null);
      } else if (e.key.toLowerCase() === "c" && !e.ctrlKey && !e.metaKey) {
        setTool("connect");
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") {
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
        const copyId = `${clipboardNode.id}-${Math.floor(Math.random() * 90 + 10)}`;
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
          for (const nid of selectedNodes) await api.deleteNode(activeLabId, nid);
          setSelectedNodes([]);
          refreshActiveLab(activeLabId);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const handleLaunchTemplate = async (name: string) => {
    if (!name) return;
    try {
      const info = await api.launchTemplate(name);
      setActiveLabId(info.id);
      setActiveTrace(null);
      setStatusMessage(`Launched template '${name}' (${info.id})`);
      await refreshLists();
      await refreshActiveLab(info.id);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleCreateBlankLab = async () => {
    try {
      const info = await api.createLab({
        name: `lab-${Math.floor(Math.random() * 900 + 100)}`,
        mode: "simulation",
        seed: 42,
      });
      setActiveLabId(info.id);
      setActiveTrace(null);
      setStatusMessage(`Created lab '${info.name}' (${info.id})`);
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
    const ifaces =
      nodeType === "router" || nodeType === "firewall"
        ? [
            { name: "eth0", address: `10.0.${seq}.1/24` },
            { name: "eth1", address: `10.0.${seq + 10}.1/24` },
          ]
        : [{ name: "eth0", address: `10.0.1.${10 + seq}/24` }];
    try {
      await api.addNode(activeLabId, { id, type: nodeType, position: { x, y }, interfaces: ifaces });
      setSelectedNodes([id]);
      setSelectedLinkId(null);
      setStatusMessage(`Added ${nodeType} '${id}'`);
      refreshActiveLab(activeLabId);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleConnectPair = async (srcId: string, dstId: string) => {
    if (!activeLabId || !topology || srcId === dstId) return;
    pushUndo(topology);
    const sNode = topology.nodes.find((n) => n.id === srcId);
    const dNode = topology.nodes.find((n) => n.id === dstId);
    if (!sNode || !dNode) return;
    const used = new Set(topology.links.flatMap((l) => [l.source, l.target]));
    const pickFree = (n: NodeSpec) => n.interfaces.find((i) => !used.has(`${n.id}:${i.name}`))?.name;
    let sIf = pickFree(sNode);
    let dIf = pickFree(dNode);
    if (!sIf) {
      sIf = `eth${sNode.interfaces.length}`;
      await api.patchNode(activeLabId, sNode.id, {
        interfaces: [...sNode.interfaces, { name: sIf, mtu: 1500, enabled: true }],
      });
    }
    if (!dIf) {
      dIf = `eth${dNode.interfaces.length}`;
      await api.patchNode(activeLabId, dNode.id, {
        interfaces: [...dNode.interfaces, { name: dIf, mtu: 1500, enabled: true }],
      });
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
    setTool("select");
    setStatusMessage(`Wired ${srcId}:${sIf} ⇄ ${dstId}:${dIf} (${lid})`);
    refreshActiveLab(activeLabId);
  };

  const handleTrace = async (srcOverride?: string) => {
    if (!activeLabId || !topology) return;
    const s = srcOverride || diagSrc || topology.nodes[0]?.id;
    const d = diagDst || topology.nodes[topology.nodes.length - 1]?.id;
    if (!s || !d) return;
    try {
      const trace = await api.tracePacket(activeLabId, {
        source_node: s,
        destination: d,
        protocol: "icmp",
      });
      setActiveTrace(trace);
      setStatusMessage(
        trace.delivered
          ? `Trace ${s} → ${d} delivered in ${(trace.total_latency_us / 1000).toFixed(2)}ms`
          : `Trace dropped at ${trace.drop_node}: ${trace.drop_detail}`
      );
      refreshActiveLab(activeLabId);
    } catch (e) {
      setErrorMessage(String(e));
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

  return (
    <div className="workbench">
      {/* TOP INSTRUMENT BAR */}
      <header className="topbar">
        <div className="brand-mark mono">
          <svg width="20" height="20" viewBox="0 0 64 64">
            <rect width="64" height="64" rx="10" fill="#0F172A" />
            <path d="M16 48 V16 L48 48 V16" fill="none" stroke="#22D3EE" strokeWidth="5.5" />
            <circle cx="16" cy="48" r="5" fill="#22D3EE" />
            <circle cx="48" cy="16" r="5" fill="#F8FAFC" />
          </svg>
          <span className="brand-title">NERO WIRE</span>
          <span className="brand-ver">v0.3</span>
        </div>

        <select
          className="inp mono"
          aria-label="Active lab"
          value={activeLabId ?? ""}
          onChange={(e) => {
            setActiveLabId(e.target.value || null);
            setActiveTrace(null);
          }}
        >
          <option value="">Select Lab...</option>
          {labs.map((l) => (
            <option key={l.id} value={l.id}>
              {l.name} ({l.id}) [{l.state}]
            </option>
          ))}
        </select>

        <button className="btn" onClick={handleCreateBlankLab}>+ Lab</button>

        <select
          className="inp"
          aria-label="Templates"
          defaultValue=""
          onChange={(e) => {
            handleLaunchTemplate(e.target.value);
            e.target.value = "";
          }}
        >
          <option value="">Templates ({templates.length})...</option>
          {templates.map((t) => (
            <option key={t.name} value={t.name}>
              {t.name} ({t.nodes}N/{t.links}L)
            </option>
          ))}
        </select>

        {activeLabId && (
          <>
            <div className="divider-v" />
            <div className="btn-group">
              <button onClick={() => api.startLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Start</button>
              <button onClick={() => api.pauseLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Pause</button>
              <button onClick={() => api.stepLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Step</button>
              <button onClick={() => api.stopLab(activeLabId).then(() => refreshActiveLab(activeLabId))}>Stop</button>
            </div>

            <button className="btn primary" onClick={() => handleTrace()}>Trace Packet</button>

            <button
              className="btn"
              onClick={async () => {
                const snap = await api.createSnapshot(activeLabId, `snap-${new Date().toISOString().slice(11, 19)}`);
                setStatusMessage(`Captured snapshot ${snap.id}`);
                refreshActiveLab(activeLabId);
              }}
            >
              Snapshot
            </button>

            <a className="btn" href={api.reportUrl(activeLabId, "markdown")} target="_blank" rel="noreferrer">
              Report
            </a>
          </>
        )}

        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6 }}>
          {labInfo && (
            <span className={`pill ${labInfo.state === "running" ? "ok" : "warn"} mono`}>
              <span className={`led ${labInfo.state === "running" ? "ok" : "warn"}`} />
              {labInfo.mode.toUpperCase()} · SEED {labInfo.seed}
            </span>
          )}
          {validation && (
            <span className={`pill ${validation.valid ? "ok" : "err"} mono`}>
              {validation.valid ? "VALID" : `${validation.errors.length} ERR`}
            </span>
          )}
          <button
            className="btn mono"
            onClick={() => {
              refreshMcpStatus();
              setMcpModalOpen(true);
            }}
            style={
              mcpSessions.length > 0
                ? { borderColor: "var(--ok)", color: "var(--ok)" }
                : undefined
            }
            title="Connect AI coding agents (Antigravity, Claude Code, Codex, Cursor, Claude Desktop) to this running app or remote Linux server via MCP"
          >
            <span className={`led ${mcpSessions.length > 0 ? "ok" : "warn"}`} style={{ marginRight: 5 }} />
            {mcpSessions.length > 0 ? `MCP · ${mcpSessions.length} LIVE` : "MCP Connect"}
          </button>
          <button className="btn" onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}>
            {theme === "dark" ? "Light" : "Dark"}
          </button>
        </div>
      </header>

      {/* THREE-COLUMN ENGINEERING WORKSPACE */}
      <div className="main-area">
        {/* LEFT HARDWARE EQUIPMENT LIBRARY */}
        <aside className="sidebar-left">
          <div className="sidebar-header">
            <span>Equipment</span>
            <span className="mono" style={{ fontSize: 10 }}>17 TYPES</span>
          </div>
          <div className="palette-scroll">
            {PALETTE_GROUPS.map((grp) => (
              <div key={grp.title}>
                <div className="palette-group-hdr">{grp.title}</div>
                {grp.items.map((item) => (
                  <div
                    key={item.type}
                    className="palette-row"
                    draggable
                    onDragStart={(e) => e.dataTransfer.setData("application/nerowire-node", item.type)}
                    onClick={() =>
                      handleAddNodeAt(item.type, 160 + Math.round((Math.random() * 340) / 20) * 20, 100 + Math.round((Math.random() * 200) / 20) * 20)
                    }
                  >
                    <DeviceGlyph type={item.type} size={16} />
                    <span>{item.label}</span>
                    <span className="palette-row-code mono">{item.code}</span>
                  </div>
                ))}
              </div>
            ))}
          </div>
        </aside>

        {/* CENTER SCHEMATIC CANVAS */}
        <TopologyCanvas
          topology={topology}
          metrics={metrics}
          templates={templates}
          selectedNodes={selectedNodes}
          selectedLinkId={selectedLinkId}
          overlay={overlay}
          tool={tool}
          connectFromNode={connectFromNode}
          activeTrace={activeTrace}
          animStep={animStep}
          canUndo={undoStack.length > 0}
          canRedo={redoStack.length > 0}
          errorMessage={errorMessage}
          onSelectNodes={(ids) => {
            setSelectedNodes(ids);
            if (ids.length === 1) setTermNodeId(ids[0]);
          }}
          onSelectLink={(id) => {
            setSelectedLinkId(id);
            if (id) setRightTab("inspector");
          }}
          onSetOverlay={setOverlay}
          onSetTool={setTool}
          onSetConnectFrom={setConnectFromNode}
          onConnectPair={handleConnectPair}
          onAddNodeAt={handleAddNodeAt}
          onMoveNodeLocal={(nid, x, y) => {
            if (!topology) return;
            setTopology({
              ...topology,
              nodes: topology.nodes.map((n) => (n.id === nid ? { ...n, position: { x, y } } : n)),
            });
          }}
          onMoveNodeCommit={async (nid, x, y) => {
            if (!activeLabId) return;
            await api.patchNode(activeLabId, nid, { position: { x, y } });
          }}
          onAutoLayout={async () => {
            if (!activeLabId || !topology) return;
            pushUndo(topology);
            const nCount = topology.nodes.length;
            const radius = Math.max(150, nCount * 36);
            const updated: TopologySpec = {
              ...topology,
              nodes: topology.nodes.map((n, i) => ({
                ...n,
                position: {
                  x: Math.round((420 + radius * Math.cos((2 * Math.PI * i) / Math.max(1, nCount))) / 20) * 20,
                  y: Math.round((240 + radius * Math.sin((2 * Math.PI * i) / Math.max(1, nCount))) / 20) * 20,
                },
              })),
            };
            await api.putTopology(activeLabId, updated);
            refreshActiveLab(activeLabId);
          }}
          onUndo={handleUndo}
          onRedo={handleRedo}
          onToggleNodePower={async (nid) => {
            if (!activeLabId || !topology) return;
            const n = topology.nodes.find((x) => x.id === nid);
            if (!n) return;
            await api.patchNode(activeLabId, nid, { enabled: !n.enabled });
            refreshActiveLab(activeLabId);
          }}
          onDeleteNode={async (nid) => {
            if (!activeLabId) return;
            pushUndo(topology);
            await api.deleteNode(activeLabId, nid);
            setSelectedNodes([]);
            refreshActiveLab(activeLabId);
          }}
          onToggleLinkUp={async (lid) => {
            if (!activeLabId || !topology) return;
            const l = topology.links.find((x) => x.id === lid);
            if (!l) return;
            await api.patchLink(activeLabId, lid, { up: !l.up });
            refreshActiveLab(activeLabId);
          }}
          onDeleteLink={async (lid) => {
            if (!activeLabId) return;
            pushUndo(topology);
            await api.deleteLink(activeLabId, lid);
            setSelectedLinkId(null);
            refreshActiveLab(activeLabId);
          }}
          onOpenTerminal={(nid) => {
            setTermNodeId(nid);
            setBottomTab("terminal");
          }}
          onTraceFromNode={(nid) => handleTrace(nid)}
          onCreateBlankLab={handleCreateBlankLab}
          onLaunchTemplate={handleLaunchTemplate}
        />

        {/* RIGHT INSPECTOR / DOCTOR / BENCHMARK / CHAOS */}
        <RightPanels
          activeLabId={activeLabId}
          topology={topology}
          metrics={metrics}
          rightTab={rightTab}
          selectedNode={selectedNodeObj}
          selectedLink={selectedLinkObj}
          snapshots={snapshots}
          diagSrc={diagSrc}
          diagDst={diagDst}
          onSetRightTab={setRightTab}
          onSetDiagSrc={setDiagSrc}
          onSetDiagDst={setDiagDst}
          onRefresh={() => activeLabId && refreshActiveLab(activeLabId)}
          onStatus={setStatusMessage}
          onStartConnect={(nid) => {
            setTool("connect");
            setConnectFromNode(nid);
          }}
        />
      </div>

      {/* BOTTOM MULTI-TAB WORKBENCH DOCK */}
      <BottomDock
        activeLabId={activeLabId}
        topology={topology}
        metrics={metrics}
        bottomTab={bottomTab}
        termNodeId={termNodeId}
        packets={packets}
        packetStats={packetStats}
        packetFilter={packetFilter}
        events={events}
        latencySeries={latencySeries}
        statusMessage={statusMessage}
        onSetBottomTab={setBottomTab}
        onSetTermNodeId={setTermNodeId}
        onSetPacketFilter={setPacketFilter}
        onRefresh={() => activeLabId && refreshActiveLab(activeLabId)}
        onStatus={setStatusMessage}
      />
      <McpConnectModal
        open={mcpModalOpen}
        mcpStatus={mcpStatus}
        liveSessions={mcpSessions}
        liveActivity={mcpActivity}
        onClose={() => setMcpModalOpen(false)}
        onRefreshStatus={refreshMcpStatus}
      />
    </div>
  );
}
