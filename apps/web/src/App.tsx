import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  PluginInfo,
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
import { LOCALES, Translations, useI18n } from "./i18n";

const PALETTE_GROUPS: Array<{
  titleKey: keyof Translations;
  items: Array<{ type: string; labelKey: keyof Translations; code: string }>;
}> = [
  {
    titleKey: "grpEndpoints",
    items: [
      { type: "computer", labelKey: "devComputer", code: "PC" },
      { type: "server", labelKey: "devServer", code: "SRV" },
      { type: "web_server", labelKey: "devWebServer", code: "WEB" },
      { type: "database_server", labelKey: "devDatabase", code: "DB" },
      { type: "iot_device", labelKey: "devIot", code: "IOT" },
      { type: "container", labelKey: "devContainer", code: "CTR" },
    ],
  },
  {
    titleKey: "grpRouting",
    items: [
      { type: "router", labelKey: "devRouter", code: "RTR" },
      { type: "switch", labelKey: "devSwitch", code: "SW" },
      { type: "layer3_switch", labelKey: "devLayer3Switch", code: "L3S" },
      { type: "load_balancer", labelKey: "devLoadBalancer", code: "LB" },
      { type: "internet_simulator", labelKey: "devInternetSim", code: "WAN" },
    ],
  },
  {
    titleKey: "grpServices",
    items: [
      { type: "firewall", labelKey: "devFirewall", code: "FW" },
      { type: "dns_server", labelKey: "devDns", code: "DNS" },
      { type: "dhcp_server", labelKey: "devDhcp", code: "DHCP" },
      { type: "vpn_gateway", labelKey: "devVpn", code: "VPN" },
      { type: "proxy_server", labelKey: "devProxy", code: "PRX" },
      { type: "custom", labelKey: "devCustom", code: "CUS" },
    ],
  },
];

export function App() {
  const { locale, meta, tr, setLocale } = useI18n();
  const [langMenuOpen, setLangMenuOpen] = useState(false);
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

  // Minimal collapsible workbench panels, search & clean popovers
  const [showLeft, setShowLeft] = useState(true);
  const [showRight, setShowRight] = useState(true);
  const [dockCollapsed, setDockCollapsed] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");
  const [newMenuOpen, setNewMenuOpen] = useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [plugins, setPlugins] = useState<PluginInfo[]>([]);

  const refreshPlugins = useCallback(async () => {
    try {
      const res = await api.listPlugins();
      setPlugins(res.plugins ?? []);
    } catch {
      // ignore
    }
  }, []);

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

  const packetFilterRef = useRef(packetFilter);
  const termNodeIdRef = useRef(termNodeId);
  const diagSrcRef = useRef(diagSrc);
  const diagDstRef = useRef(diagDst);
  packetFilterRef.current = packetFilter;
  termNodeIdRef.current = termNodeId;
  diagSrcRef.current = diagSrc;
  diagDstRef.current = diagDst;

  const refreshActiveLab = useCallback(async (labId: string, filterOverride?: string) => {
    const activeFilter = filterOverride !== undefined ? filterOverride : packetFilterRef.current;
    try {
      const [data, pktRes, pStats, evRes, snapRes] = await Promise.all([
        api.getLab(labId),
        api.queryPackets(labId, activeFilter),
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
        if (!termNodeIdRef.current || !data.topology.nodes.some((n) => n.id === termNodeIdRef.current)) {
          setTermNodeId(data.topology.nodes[0].id);
        }
        if (!diagSrcRef.current || !data.topology.nodes.some((n) => n.id === diagSrcRef.current)) {
          setDiagSrc(data.topology.nodes[0].id);
        }
        if (!diagDstRef.current || !data.topology.nodes.some((n) => n.id === diagDstRef.current)) {
          setDiagDst(data.topology.nodes[data.topology.nodes.length - 1].id);
        }
      }
      setErrorMessage(null);
    } catch (e) {
      setErrorMessage(String(e));
    }
  }, []);

  const handleApplyPacketFilter = useCallback(
    (nextFilter: string) => {
      setPacketFilter(nextFilter);
      packetFilterRef.current = nextFilter;
      if (activeLabId) {
        refreshActiveLab(activeLabId, nextFilter);
      }
    },
    [activeLabId, refreshActiveLab]
  );

  useEffect(() => {
    refreshLists();
    refreshMcpStatus();
    refreshPlugins();
  }, [refreshLists, refreshMcpStatus, refreshPlugins]);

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
          parsed.event_type === "link_added" ||
          parsed.event_type === "link_removed" ||
          parsed.event_type === "node_added" ||
          parsed.event_type === "node_updated" ||
          parsed.event_type === "node_removed" ||
          parsed.event_type === "lab_started" ||
          parsed.event_type === "lab_stopped" ||
          parsed.event_type === "lab_paused" ||
          parsed.event_type === "lab_resumed" ||
          parsed.event_type === "snapshot_restored" ||
          parsed.event_type === "node_exec"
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

  const onKeyRef = useRef<(e: KeyboardEvent) => Promise<void>>(async () => {});
  onKeyRef.current = async (e: KeyboardEvent) => {
    const tag = (e.target as HTMLElement)?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (e.key === "Escape") {
      setConnectFromNode(null);
      setTool("select");
      setNewMenuOpen(false);
      setMoreMenuOpen(false);
      setLangMenuOpen(false);
    } else if (e.key === "[") {
      setShowLeft((v) => !v);
    } else if (e.key === "]") {
      setShowRight((v) => !v);
    } else if (e.key === "`") {
      setDockCollapsed((v) => !v);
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
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v" && clipboardNode && activeLabId && topology) {
      pushUndo(topology);
      const existing = new Set(topology.nodes.map((n) => n.id));
      let n = 1;
      let copyId = `${clipboardNode.id}-copy`;
      while (existing.has(copyId)) {
        n += 1;
        copyId = `${clipboardNode.id}-copy-${n}`;
      }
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

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      void onKeyRef.current(e);
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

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
    const existingIds = new Set(topology.nodes.map((n) => n.id));
    const usedAddrs = new Set(
      topology.nodes.flatMap((n) => n.interfaces.map((i) => (i.address ?? "").split("/")[0]).filter(Boolean))
    );
    const prefix = nodeType.split("_")[0].slice(0, 4);
    let seq = topology.nodes.length + 1;
    while (existingIds.has(`${prefix}-${seq}`)) seq += 1;
    const id = `${prefix}-${seq}`;

    const pickFreeIp = (subnetThird: number, startHost: number) => {
      let host = startHost;
      while (host < 254 && usedAddrs.has(`10.0.${subnetThird}.${host}`)) host += 1;
      const ip = `10.0.${subnetThird}.${host}`;
      usedAddrs.add(ip);
      return `${ip}/24`;
    };

    let ifaces: Array<{ name: string; address?: string }> = [];
    if (nodeType === "switch" || nodeType === "layer3_switch") {
      ifaces = [{ name: "eth0" }, { name: "eth1" }];
    } else if (nodeType === "router" || nodeType === "firewall" || nodeType === "vpn_gateway" || nodeType === "load_balancer") {
      let s1 = seq;
      while (usedAddrs.has(`10.0.${s1}.1`) && s1 < 240) s1 += 1;
      ifaces = [
        { name: "eth0", address: pickFreeIp(s1, 1) },
        { name: "eth1", address: pickFreeIp(s1 + 10, 1) },
      ];
    } else {
      ifaces = [{ name: "eth0", address: pickFreeIp(1, 10 + seq) }];
    }

    const defaultServices =
      nodeType === "web_server"
        ? [{ name: "http", kind: "http", port: 80, running: true }]
        : nodeType === "dns_server"
        ? [{ name: "dns", kind: "dns", port: 53, running: true }]
        : nodeType === "dhcp_server"
        ? [{ name: "dhcp", kind: "dhcp", port: 67, running: true }]
        : nodeType === "database_server"
        ? [{ name: "database", kind: "database", port: 5432, running: true }]
        : nodeType === "proxy_server"
        ? [{ name: "proxy", kind: "http_proxy", port: 8080, running: true }]
        : nodeType === "vpn_gateway"
        ? [{ name: "wireguard", kind: "wireguard", port: 51820, running: true }]
        : [];

    try {
      await api.addNode(activeLabId, {
        id,
        type: nodeType,
        position: { x, y },
        interfaces: ifaces,
        services: defaultServices,
      });
      setSelectedNodes([id]);
      setSelectedLinkId(null);
      setStatusMessage(`Added ${nodeType} '${id}'`);
      refreshActiveLab(activeLabId);
    } catch (e) {
      setErrorMessage(String(e));
    }
  };

  const handleConnectPair = async (srcId: string, dstId: string) => {
    if (!activeLabId || !topology || srcId === dstId) {
      setConnectFromNode(null);
      return;
    }
    pushUndo(topology);
    const sNode = topology.nodes.find((n) => n.id === srcId);
    const dNode = topology.nodes.find((n) => n.id === dstId);
    if (!sNode || !dNode) return;
    const used = new Set(topology.links.flatMap((l) => [l.source, l.target]));
    const pickFree = (n: NodeSpec) => n.interfaces.find((i) => !used.has(`${n.id}:${i.name}`))?.name;
    const nextEthName = (n: NodeSpec) => {
      const names = new Set(n.interfaces.map((i) => i.name));
      let idx = 0;
      while (names.has(`eth${idx}`)) idx += 1;
      return `eth${idx}`;
    };
    try {
      let sIf = pickFree(sNode);
      let dIf = pickFree(dNode);
      if (!sIf) {
        sIf = nextEthName(sNode);
        await api.patchNode(activeLabId, sNode.id, {
          interfaces: [...sNode.interfaces, { name: sIf, mtu: 1500, enabled: true }],
        });
      }
      if (!dIf) {
        dIf = nextEthName(dNode);
        await api.patchNode(activeLabId, dNode.id, {
          interfaces: [...dNode.interfaces, { name: dIf, mtu: 1500, enabled: true }],
        });
      }
      const usedLinkIds = new Set(topology.links.map((l) => l.id));
      let lseq = topology.links.length + 1;
      while (usedLinkIds.has(`link-${String(lseq).padStart(2, "0")}`)) lseq += 1;
      const lid = `link-${String(lseq).padStart(2, "0")}`;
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
    } catch (e) {
      setConnectFromNode(null);
      setErrorMessage(String(e));
    }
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

  const filteredPalette = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    return PALETTE_GROUPS.map((g) => ({
      title: String(tr[g.titleKey]),
      items: g.items
        .map((it) => ({ ...it, label: String(tr[it.labelKey]) }))
        .filter(
          (it) =>
            !q ||
            it.label.toLowerCase().includes(q) ||
            it.code.toLowerCase().includes(q) ||
            it.type.toLowerCase().includes(q)
        ),
    })).filter((g) => g.items.length > 0);
  }, [paletteQuery, tr]);

  return (
    <div
      className={`workbench ${dockCollapsed ? "dock-collapsed" : ""}`}
      onClick={() => {
        if (newMenuOpen) setNewMenuOpen(false);
        if (moreMenuOpen) setMoreMenuOpen(false);
        if (langMenuOpen) setLangMenuOpen(false);
      }}
    >
      {/* MINIMAL SINGLE-ROW HEADER */}
      <header className="topbar">
        <div className="brand-mark mono">
          <svg width="18" height="18" viewBox="0 0 64 64">
            <rect width="64" height="64" rx="12" fill="#0F172A" />
            <path d="M16 48 V16 L48 48 V16" fill="none" stroke="#38BDF8" strokeWidth="5.5" />
            <circle cx="16" cy="48" r="5" fill="#38BDF8" />
            <circle cx="48" cy="16" r="5" fill="#F8FAFC" />
          </svg>
          <span className="brand-title">{tr.appTitle}</span>
        </div>

        {/* Unified Lab Switcher + Clean New/Templates Menu */}
        <select
          className="inp mono"
          style={{ maxWidth: 220 }}
          aria-label={tr.selectLab}
          value={activeLabId ?? ""}
          onChange={(e) => {
            setActiveLabId(e.target.value || null);
            setActiveTrace(null);
          }}
        >
          <option value="">{tr.selectLab}</option>
          {labs.map((l) => (
            <option key={l.id} value={l.id}>
              {l.name} ({l.state})
            </option>
          ))}
        </select>

        <div className="topbar-menu-wrap" onClick={(e) => e.stopPropagation()}>
          <button
            className="btn"
            onClick={() => {
              setMoreMenuOpen(false);
              setLangMenuOpen(false);
              setNewMenuOpen((o) => !o);
            }}
          >
            {tr.newBtn}
          </button>
          {newMenuOpen && (
            <div className="popover-menu left-align">
              <button
                className="popover-item"
                style={{ fontWeight: 600 }}
                onClick={() => {
                  setNewMenuOpen(false);
                  handleCreateBlankLab();
                }}
              >
                <span>{tr.blankLab}</span>
                <span className="mono" style={{ fontSize: 10, color: "var(--accent)" }}>{tr.emptyTag}</span>
              </button>
              <div className="popover-divider" />
              <div className="popover-label">{tr.templatesLabel} ({templates.length})</div>
              {templates.map((t) => (
                <button
                  key={t.name}
                  className="popover-item"
                  onClick={() => {
                    setNewMenuOpen(false);
                    handleLaunchTemplate(t.name);
                  }}
                >
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {t.name}
                  </span>
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-faint)" }}>
                    {t.nodes}N/{t.links}L
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {activeLabId && (
          <>
            <div className="divider-v" />
            <div className="btn-group">
              <button
                className={labInfo?.state === "running" ? "active" : ""}
                onClick={() => {
                  const action =
                    labInfo?.state === "paused" ? api.resumeLab(activeLabId) : api.startLab(activeLabId);
                  action.then(() => refreshActiveLab(activeLabId)).catch((e) => setErrorMessage(String(e)));
                }}
              >
                {tr.run}
              </button>
              <button
                className={labInfo?.state === "paused" ? "active" : ""}
                onClick={() =>
                  api.pauseLab(activeLabId).then(() => refreshActiveLab(activeLabId)).catch((e) => setErrorMessage(String(e)))
                }
              >
                {tr.pause}
              </button>
              <button
                onClick={() =>
                  api.stepLab(activeLabId).then(() => refreshActiveLab(activeLabId)).catch((e) => setErrorMessage(String(e)))
                }
              >
                {tr.step}
              </button>
            </div>

            <button className="btn primary" onClick={() => handleTrace()}>
              {tr.trace}
            </button>
          </>
        )}

        <div style={{ marginInlineStart: "auto", display: "flex", alignItems: "center", gap: 6 }}>
          {validation && (
            <span
              className={`pill ${validation.valid ? "ok" : "err"} mono`}
              title={validation.valid ? tr.valid : validation.errors.map((e) => e.message).join("\n")}
            >
              <span className={`led ${validation.valid ? "ok" : "err"}`} />
              {validation.valid ? tr.valid : `${validation.errors.length} ${tr.errSuffix}`}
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
            title={tr.mcpModalTitle}
          >
            <span className={`led ${mcpSessions.length > 0 ? "ok" : "warn"}`} />
            {mcpSessions.length > 0 ? `${tr.mcpLive} · ${mcpSessions.length}` : tr.mcp}
          </button>

          {/* Compact Multi-Language Switcher */}
          <div className="topbar-menu-wrap" onClick={(e) => e.stopPropagation()}>
            <button
              className="btn ghost mono"
              onClick={() => {
                setNewMenuOpen(false);
                setMoreMenuOpen(false);
                setLangMenuOpen((o) => !o);
              }}
              title={tr.language}
            >
              {meta.shortLabel} ▾
            </button>
            {langMenuOpen && (
              <div className="popover-menu" style={{ minWidth: 190 }}>
                <div className="popover-label">{tr.language}</div>
                {LOCALES.map((loc) => (
                  <button
                    key={loc.code}
                    className="popover-item"
                    style={locale === loc.code ? { background: "var(--accent-bg)", color: "var(--accent)" } : undefined}
                    onClick={() => {
                      setLocale(loc.code);
                      setLangMenuOpen(false);
                    }}
                  >
                    <span>{loc.nativeName}</span>
                    <span className="mono" style={{ fontSize: 10, color: "var(--text-faint)" }}>
                      {loc.shortLabel}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="divider-v" />

          {/* Clean Panel Toggles */}
          <button
            className={`btn ghost ${showLeft ? "active" : ""}`}
            onClick={() => setShowLeft((v) => !v)}
            title={tr.toggleLeft}
          >
            ◧
          </button>
          <button
            className={`btn ghost ${!dockCollapsed ? "active" : ""}`}
            onClick={() => setDockCollapsed((v) => !v)}
            title={tr.toggleDock}
          >
            ⬓
          </button>
          <button
            className={`btn ghost ${showRight ? "active" : ""}`}
            onClick={() => setShowRight((v) => !v)}
            title={tr.toggleRight}
          >
            ◨
          </button>

          {/* Clean Overflow Menu for Snapshot, Report, Plugins, Theme */}
          <div className="topbar-menu-wrap" onClick={(e) => e.stopPropagation()}>
            <button
              className="btn ghost"
              onClick={() => {
                setNewMenuOpen(false);
                setLangMenuOpen(false);
                refreshPlugins();
                setMoreMenuOpen((o) => !o);
              }}
              title={`${tr.snapshotCreate} / ${tr.pluginsLabel} / ${tr.appearance}`}
            >
              ⋯
            </button>
            {moreMenuOpen && (
              <div className="popover-menu">
                {activeLabId && (
                  <>
                    <button
                      className="popover-item"
                      onClick={async () => {
                        setMoreMenuOpen(false);
                        const snap = await api.createSnapshot(
                          activeLabId,
                          `snap-${new Date().toISOString().slice(11, 19)}`
                        );
                        setStatusMessage(`${tr.snapshotCreate}: ${snap.id}`);
                        refreshActiveLab(activeLabId);
                      }}
                    >
                      <span>{tr.snapshotCreate}</span>
                      <span className="mono" style={{ fontSize: 10, color: "var(--text-faint)" }}>SAVE</span>
                    </button>
                    <button
                      className="popover-item"
                      onClick={async () => {
                        setMoreMenuOpen(false);
                        try {
                          await api.downloadFile(api.reportUrl(activeLabId, "markdown"), `${activeLabId}-report.md`);
                          setStatusMessage(`Exported report for '${activeLabId}'`);
                        } catch (e) {
                          setErrorMessage(String(e));
                        }
                      }}
                    >
                      <span>{tr.exportReport}</span>
                      <span className="mono" style={{ fontSize: 10, color: "var(--text-faint)" }}>MD</span>
                    </button>
                    <button
                      className="popover-item"
                      onClick={() => {
                        setMoreMenuOpen(false);
                        api.stopLab(activeLabId).then(() => refreshActiveLab(activeLabId)).catch((e) => setErrorMessage(String(e)));
                      }}
                    >
                      <span>{tr.stopSimulation}</span>
                      <span className="mono" style={{ fontSize: 10, color: "var(--err)" }}>STOP</span>
                    </button>
                    <div className="popover-divider" />
                  </>
                )}

                <div className="popover-label">{tr.pluginsLabel} ({plugins.length})</div>
                {plugins.map((pl) => {
                  const en = pl.state === "enabled";
                  return (
                    <button
                      key={pl.manifest.id}
                      className="popover-item"
                      onClick={async () => {
                        await api.togglePlugin(pl.manifest.id, !en);
                        refreshPlugins();
                        if (activeLabId) refreshActiveLab(activeLabId);
                      }}
                    >
                      <span>{pl.manifest.name}</span>
                      <span className={`pill ${en ? "ok" : ""}`} style={{ padding: "1px 5px", fontSize: 9.5 }}>
                        {en ? "ON" : "OFF"}
                      </span>
                    </button>
                  );
                })}

                <div className="popover-divider" />
                <button
                  className="popover-item"
                  onClick={() => {
                    setTheme((t) => (t === "dark" ? "light" : "dark"));
                    setMoreMenuOpen(false);
                  }}
                >
                  <span>{tr.appearance}</span>
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-dim)" }}>
                    {theme === "dark" ? tr.lightMode : tr.darkMode}
                  </span>
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* THREE-COLUMN COLLAPSIBLE ENGINEERING WORKSPACE */}
      <div className={`main-area ${!showLeft ? "hide-left" : ""} ${!showRight ? "hide-right" : ""}`}>
        {/* LEFT HARDWARE EQUIPMENT LIBRARY */}
        <aside className="sidebar-left">
          <div className="sidebar-header">
            <span>{tr.devices}</span>
            <span className="mono" style={{ fontSize: 10 }}>17</span>
          </div>
          <div style={{ padding: "6px 8px 2px" }}>
            <input
              className="inp"
              style={{ width: "100%", padding: "4px 7px", fontSize: 11.5 }}
              placeholder={tr.searchDevice}
              value={paletteQuery}
              onChange={(e) => setPaletteQuery(e.target.value)}
            />
          </div>
          <div className="palette-scroll">
            {filteredPalette.map((grp) => (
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
        collapsed={dockCollapsed}
        onToggleCollapse={() => setDockCollapsed((v) => !v)}
        onSetBottomTab={setBottomTab}
        onSetTermNodeId={setTermNodeId}
        onSetPacketFilter={setPacketFilter}
        onApplyPacketFilter={handleApplyPacketFilter}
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
