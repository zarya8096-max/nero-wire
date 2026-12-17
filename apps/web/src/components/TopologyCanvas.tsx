import React, { useMemo, useRef, useState } from "react";
import {
  NodeSpec,
  PacketTraceResult,
  SimMetrics,
  TemplateSummary,
  TopologySpec,
} from "../api";
import { deviceAccentColor, DeviceGlyph } from "./DeviceGlyph";
import { useI18n } from "../i18n";

export type OverlayMode = "none" | "health" | "bandwidth" | "latency" | "loss";
export type CanvasTool = "select" | "connect";

interface ContextMenuState {
  x: number;
  y: number;
  kind: "node" | "link";
  id: string;
}

interface Props {
  topology: TopologySpec | null;
  metrics: SimMetrics | null;
  templates: TemplateSummary[];
  selectedNodes: string[];
  selectedLinkId: string | null;
  overlay: OverlayMode;
  tool: CanvasTool;
  connectFromNode: string | null;
  activeTrace: PacketTraceResult | null;
  animStep: number;
  canUndo: boolean;
  canRedo: boolean;
  errorMessage: string | null;
  onSelectNodes: (ids: string[]) => void;
  onSelectLink: (id: string | null) => void;
  onSetOverlay: (m: OverlayMode) => void;
  onSetTool: (t: CanvasTool) => void;
  onSetConnectFrom: (id: string | null) => void;
  onConnectPair: (src: string, dst: string) => void;
  onAddNodeAt: (nodeType: string, x: number, y: number) => void;
  onMoveNodeLocal: (nodeId: string, x: number, y: number) => void;
  onMoveNodeCommit: (nodeId: string, x: number, y: number) => void;
  onAutoLayout: () => void;
  onUndo: () => void;
  onRedo: () => void;
  onToggleNodePower: (nodeId: string) => void;
  onDeleteNode: (nodeId: string) => void;
  onToggleLinkUp: (linkId: string) => void;
  onDeleteLink: (linkId: string) => void;
  onOpenTerminal: (nodeId: string) => void;
  onTraceFromNode: (nodeId: string) => void;
  onCreateBlankLab: () => void;
  onLaunchTemplate: (name: string) => void;
}

export const TopologyCanvas: React.FC<Props> = ({
  topology,
  metrics,
  templates,
  selectedNodes,
  selectedLinkId,
  overlay,
  tool,
  connectFromNode,
  activeTrace,
  animStep,
  canUndo,
  canRedo,
  errorMessage,
  onSelectNodes,
  onSelectLink,
  onSetOverlay,
  onSetTool,
  onSetConnectFrom,
  onConnectPair,
  onAddNodeAt,
  onMoveNodeLocal,
  onMoveNodeCommit,
  onAutoLayout,
  onUndo,
  onRedo,
  onToggleNodePower,
  onDeleteNode,
  onToggleLinkUp,
  onDeleteLink,
  onOpenTerminal,
  onTraceFromNode,
  onCreateBlankLab,
  onLaunchTemplate,
}) => {
  const { tr } = useI18n();
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 36, y: 28 });
  const [gridSnap, setGridSnap] = useState(true);
  const [dragging, setDragging] = useState<{
    id: string;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    lastX: number;
    lastY: number;
  } | null>(null);
  const [panning, setPanning] = useState<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [cursorWorld, setCursorWorld] = useState<{ x: number; y: number } | null>(null);
  const [ctxMenu, setCtxMenu] = useState<ContextMenuState | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const nodeCoords = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    if (!topology) return map;
    topology.nodes.forEach((n, idx) => {
      if (n.position) {
        map.set(n.id, { x: n.position.x, y: n.position.y });
      } else {
        const col = idx % 4;
        const row = Math.floor(idx / 4);
        map.set(n.id, { x: 140 + col * 220, y: 120 + row * 150 });
      }
    });
    return map;
  }, [topology]);

  const toWorld = (clientX: number, clientY: number) => {
    if (!svgRef.current) return { x: 0, y: 0 };
    const rect = svgRef.current.getBoundingClientRect();
    return {
      x: (clientX - rect.left - pan.x) / zoom,
      y: (clientY - rect.top - pan.y) / zoom,
    };
  };

  const tracedLinkIds = useMemo(() => {
    if (!activeTrace) return new Set<string>();
    return new Set(activeTrace.hops.map((h) => h.link_id).filter((x): x is string => Boolean(x)));
  }, [activeTrace]);

  const activeHop = activeTrace && animStep >= 0 ? activeTrace.hops[animStep] : null;

  const fitView = () => {
    if (!topology || topology.nodes.length === 0 || !svgRef.current) {
      setZoom(1);
      setPan({ x: 36, y: 28 });
      return;
    }
    const rect = svgRef.current.getBoundingClientRect();
    const xs = Array.from(nodeCoords.values()).map((p) => p.x);
    const ys = Array.from(nodeCoords.values()).map((p) => p.y);
    const minX = Math.min(...xs) - 90;
    const maxX = Math.max(...xs) + 90;
    const minY = Math.min(...ys) - 60;
    const maxY = Math.max(...ys) + 60;
    const w = Math.max(200, maxX - minX);
    const h = Math.max(200, maxY - minY);
    const nextZoom = Math.min(1.4, Math.max(0.4, Math.min(rect.width / w, rect.height / h) * 0.88));
    setZoom(+nextZoom.toFixed(2));
    setPan({
      x: Math.round((rect.width - w * nextZoom) / 2 - minX * nextZoom),
      y: Math.round((rect.height - h * nextZoom) / 2 - minY * nextZoom),
    });
  };

  return (
    <main className="canvas-pane" onClick={() => setCtxMenu(null)}>
      {/* INTEGRATED CAD CANVAS TOOLBAR */}
      <div className="canvas-toolbar">
        <div className="btn-group">
          <button
            className={tool === "select" ? "active" : ""}
            onClick={() => {
              onSetTool("select");
              onSetConnectFrom(null);
            }}
            title={`${tr.selectTool} (V)`}
          >
            {tr.selectTool}
          </button>
          <button
            className={tool === "connect" ? "active" : ""}
            onClick={() => onSetTool("connect")}
            title={`${tr.connectLinkTool} (C)`}
          >
            {tr.connectLinkTool}
          </button>
        </div>

        <div className="divider-v" />

        <div className="btn-group" aria-label="Telemetry overlay">
          {(
            [
              ["none", tr.overlayNone],
              ["health", tr.overlayHealth],
              ["bandwidth", tr.overlayBandwidth],
              ["latency", tr.overlayLatency],
              ["loss", tr.overlayLoss],
            ] as Array<[OverlayMode, string]>
          ).map(([m, lbl]) => (
            <button key={m} className={overlay === m ? "active" : ""} onClick={() => onSetOverlay(m)}>
              {lbl}
            </button>
          ))}
        </div>

        <div className="divider-v" />

        <button className="btn" onClick={() => setZoom((z) => Math.max(0.35, +(z - 0.15).toFixed(2)))}>-</button>
        <span className="mono" style={{ fontSize: 11, color: "var(--text-dim)", minWidth: 38, textAlign: "center" }}>
          {Math.round(zoom * 100)}%
        </span>
        <button className="btn" onClick={() => setZoom((z) => Math.min(2.5, +(z + 0.15).toFixed(2)))}>+</button>
        <button className="btn" onClick={fitView}>{tr.fit}</button>
        <button className="btn" onClick={() => setGridSnap((g) => !g)}>
          {gridSnap ? tr.snapOn : tr.snapOff}
        </button>
        <button className="btn" onClick={onAutoLayout} disabled={!topology}>{tr.layout}</button>
        <button className="btn" onClick={onUndo} disabled={!canUndo}>{tr.undo}</button>
        <button className="btn" onClick={onRedo} disabled={!canRedo}>{tr.redo}</button>

        {connectFromNode && (
          <span className="pill warn">
            {tr.wiringFrom} <strong className="mono">{connectFromNode}</strong> — {tr.clickDestination}
            <button className="btn" style={{ padding: "1px 5px" }} onClick={() => onSetConnectFrom(null)}>{tr.esc}</button>
          </span>
        )}
        {errorMessage && <span className="pill err" style={{ marginInlineStart: "auto" }}>{errorMessage}</span>}
      </div>

      {/* SCHEMATIC STAGE */}
      <div
        className="canvas-stage"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          const ntype = e.dataTransfer.getData("application/nerowire-node");
          if (!ntype) return;
          const pt = toWorld(e.clientX, e.clientY);
          onAddNodeAt(ntype, gridSnap ? Math.round(pt.x / 20) * 20 : pt.x, gridSnap ? Math.round(pt.y / 20) * 20 : pt.y);
        }}
      >
        {!topology ? (
          <div style={{ display: "grid", placeItems: "center", height: "100%", padding: 32 }}>
            <div style={{ maxWidth: 520, border: "1px solid var(--border-strong)", background: "var(--bg-panel)", borderRadius: 6, padding: 22 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
                <DeviceGlyph type="router" size={24} />
                <div>
                  <div style={{ fontWeight: 700, fontSize: 14 }}>{tr.welcomeTitle}</div>
                  <div style={{ fontSize: 11.5, color: "var(--text-dim)" }}>
                    {tr.welcomeSubtitle}
                  </div>
                </div>
              </div>
              <p style={{ color: "var(--text-dim)", margin: "0 0 14px", lineHeight: 1.6 }}>
                {tr.welcomeDesc}
              </p>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button className="btn primary" onClick={onCreateBlankLab}>{tr.createEmptyLab}</button>
                {templates.slice(0, 3).map((t) => (
                  <button key={t.name} className="btn" onClick={() => onLaunchTemplate(t.name)}>
                    {t.name}
                  </button>
                ))}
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
                onSelectNodes([]);
                onSelectLink(null);
                setPanning({ startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y });
              }
            }}
            onMouseMove={(e) => {
              if (connectFromNode) {
                setCursorWorld(toWorld(e.clientX, e.clientY));
              }
              if (panning) {
                setPan({
                  x: panning.origX + (e.clientX - panning.startX),
                  y: panning.origY + (e.clientY - panning.startY),
                });
              } else if (dragging) {
                const dx = (e.clientX - dragging.startX) / zoom;
                const dy = (e.clientY - dragging.startY) / zoom;
                let nx = dragging.origX + dx;
                let ny = dragging.origY + dy;
                if (gridSnap) {
                  nx = Math.round(nx / 20) * 20;
                  ny = Math.round(ny / 20) * 20;
                }
                setDragging({ ...dragging, lastX: nx, lastY: ny });
                onMoveNodeLocal(dragging.id, nx, ny);
              }
            }}
            onMouseUp={() => {
              setPanning(null);
              if (dragging) {
                const d = dragging;
                setDragging(null);
                if (d.lastX !== d.origX || d.lastY !== d.origY) {
                  onMoveNodeCommit(d.id, d.lastX, d.lastY);
                }
              }
            }}
          >
            <defs>
              <pattern id="nw-minor-grid" width="20" height="20" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="0.9" fill="var(--grid-minor)" />
              </pattern>
              <pattern id="nw-major-grid" width="100" height="100" patternUnits="userSpaceOnUse">
                <rect width="100" height="100" fill="url(#nw-minor-grid)" />
                <path d="M 100 0 L 0 0 0 100" fill="none" stroke="var(--grid-major)" strokeWidth="0.6" opacity="0.55" />
              </pattern>
            </defs>
            <rect width="100%" height="100%" fill="url(#nw-major-grid)" pointerEvents="none" />

            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {/* RUBBER-BAND CONNECT LINE */}
              {connectFromNode && cursorWorld && nodeCoords.get(connectFromNode) && (
                <line
                  x1={nodeCoords.get(connectFromNode)!.x}
                  y1={nodeCoords.get(connectFromNode)!.y}
                  x2={cursorWorld.x}
                  y2={cursorWorld.y}
                  stroke="var(--accent)"
                  strokeWidth="2"
                  strokeDasharray="5 4"
                  pointerEvents="none"
                />
              )}

              {/* LINKS */}
              {topology.links.map((link) => {
                const [srcId, srcIf] = link.source.split(":");
                const [dstId, dstIf] = link.target.split(":");
                const p1 = nodeCoords.get(srcId);
                const p2 = nodeCoords.get(dstId);
                if (!p1 || !p2) return null;

                const lm = metrics?.links.find((m) => m.link_id === link.id);
                const isSelected = selectedLinkId === link.id;
                const isOnTrace = tracedLinkIds.has(link.id);
                const isActiveAnim = activeHop?.link_id === link.id;

                let stroke = !link.up ? "var(--err)" : isSelected ? "var(--accent)" : "var(--link-idle)";
                if (overlay === "health" && lm) {
                  stroke = !lm.up ? "var(--err)" : lm.configured_loss_percent > 1 ? "var(--warn)" : "var(--ok)";
                } else if (overlay === "loss" && lm && lm.configured_loss_percent > 0) {
                  stroke = "var(--warn)";
                }
                if (isOnTrace) stroke = "#22d3ee";

                const mx = (p1.x + p2.x) / 2;
                const my = (p1.y + p2.y) / 2;

                let pillText = "";
                if (overlay === "latency") pillText = `${link.latency}`;
                else if (overlay === "bandwidth") pillText = `${link.bandwidth}`;
                else if (overlay === "loss") pillText = `${link.packet_loss} loss`;
                else if (overlay === "health") pillText = link.up ? `${lm?.packets_transmitted ?? 0} pkt` : "DOWN";

                return (
                  <g
                    key={link.id}
                    style={{ cursor: "pointer" }}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectLink(link.id);
                      onSelectNodes([]);
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      onSelectLink(link.id);
                      setCtxMenu({ x: e.clientX, y: e.clientY, kind: "link", id: link.id });
                    }}
                  >
                    {/* Wide invisible hit target for easy clicking */}
                    <line x1={p1.x} y1={p1.y} x2={p2.x} y2={p2.y} stroke="transparent" strokeWidth="14" />
                    <line
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke={stroke}
                      strokeWidth={isSelected || isOnTrace ? 3 : 1.9}
                      strokeDasharray={!link.up ? "6 5" : undefined}
                      className={isOnTrace && animStep >= 0 ? "link-flow-anim" : undefined}
                    />
                    {/* Interface labels near endpoints when selected */}
                    {isSelected && (
                      <>
                        <text x={p1.x + (p2.x - p1.x) * 0.22} y={p1.y + (p2.y - p1.y) * 0.22 - 6} fontSize="9.5" fill="var(--accent)" className="mono" textAnchor="middle">
                          {srcIf}
                        </text>
                        <text x={p1.x + (p2.x - p1.x) * 0.78} y={p1.y + (p2.y - p1.y) * 0.78 - 6} fontSize="9.5" fill="var(--accent)" className="mono" textAnchor="middle">
                          {dstIf}
                        </text>
                      </>
                    )}
                    {pillText && (
                      <g transform={`translate(${mx}, ${my})`}>
                        <rect
                          x="-34"
                          y="-9"
                          width="68"
                          height="17"
                          rx="3"
                          fill="var(--bg-panel)"
                          stroke={!link.up ? "var(--err)" : isSelected ? "var(--accent)" : "var(--border-strong)"}
                          strokeWidth="1"
                        />
                        <text
                          x="0"
                          y="3"
                          textAnchor="middle"
                          fontSize="9.5"
                          fill={!link.up ? "var(--err)" : "var(--text)"}
                          className="mono"
                        >
                          {pillText}
                        </text>
                      </g>
                    )}
                    {isActiveAnim && (
                      <g transform={`translate(${mx}, ${my})`}>
                        <circle r="9" fill="rgba(34,211,238,0.22)" />
                        <circle r="4.5" fill="#22d3ee" stroke="#ffffff" strokeWidth="1.5" />
                      </g>
                    )}
                  </g>
                );
              })}

              {/* HARDWARE SCHEMATIC NODES */}
              {topology.nodes.map((node: NodeSpec) => {
                const pos = nodeCoords.get(node.id) ?? { x: 100, y: 100 };
                const isSel = selectedNodes.includes(node.id);
                const accent = deviceAccentColor(node.type);
                const nm = metrics?.nodes.find((m) => m.node_id === node.id);
                const isDropNode = activeTrace && !activeTrace.delivered && activeTrace.drop_node === node.id;
                const isActiveHopNode = activeHop?.node_id === node.id;
                const firstWithIp = node.interfaces.find((i) => i.address || i.ipv6_address);
                const primaryIp = firstWithIp?.address ?? firstWithIp?.ipv6_address ?? "L2 / unassigned";
                const border = isDropNode
                  ? "var(--err)"
                  : isActiveHopNode
                  ? "#22d3ee"
                  : !node.enabled
                  ? "var(--err)"
                  : isSel
                  ? "var(--accent)"
                  : "var(--border-strong)";

                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    style={{ cursor: tool === "connect" || connectFromNode ? "crosshair" : "grab" }}
                    onMouseDown={(e) => {
                      e.stopPropagation();
                      if (connectFromNode) {
                        if (connectFromNode === node.id) {
                          onSetConnectFrom(null);
                        } else {
                          onConnectPair(connectFromNode, node.id);
                        }
                        return;
                      }
                      if (tool === "connect") {
                        onSetConnectFrom(node.id);
                        return;
                      }
                      if (e.shiftKey) {
                        onSelectNodes(selectedNodes.includes(node.id) ? selectedNodes : [...selectedNodes, node.id]);
                      } else {
                        onSelectNodes([node.id]);
                      }
                      onSelectLink(null);
                      setDragging({
                        id: node.id,
                        startX: e.clientX,
                        startY: e.clientY,
                        origX: pos.x,
                        origY: pos.y,
                        lastX: pos.x,
                        lastY: pos.y,
                      });
                    }}
                    onDoubleClick={(e) => {
                      e.stopPropagation();
                      onOpenTerminal(node.id);
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      onSelectNodes([node.id]);
                      setCtxMenu({ x: e.clientX, y: e.clientY, kind: "node", id: node.id });
                    }}
                  >
                    {/* Main hardware chassis */}
                    <rect
                      x="-68"
                      y="-29"
                      width="136"
                      height="58"
                      rx="5"
                      fill="var(--bg-panel)"
                      stroke={border}
                      strokeWidth={isSel || isDropNode || isActiveHopNode ? 2.2 : 1.2}
                      opacity={node.enabled ? 1 : 0.6}
                    />
                    {/* Precision top category rail */}
                    <rect x="-67" y="-28" width="134" height="3" rx="1" fill={node.enabled ? accent : "var(--err)"} />

                    {/* Hardware schematic icon */}
                    <g transform="translate(-59, -18)">
                      <DeviceGlyph type={node.type} size={18} color={node.enabled ? accent : "#ef4444"} />
                    </g>

                    {/* Status LED + Node ID */}
                    <circle cx="57" cy="-14" r="3.5" fill={node.enabled ? "var(--ok)" : "var(--err)"} />
                    <text x="-35" y="-11" fontSize="11.5" fontWeight="700" fill="var(--text)" className="mono">
                      {node.id.length > 13 ? node.id.slice(0, 12) + "…" : node.id}
                    </text>

                    {/* Primary IP / CIDR */}
                    <text x="-35" y="4" fontSize="10" fill="var(--accent)" className="mono">
                      {primaryIp.length > 17 ? primaryIp.slice(0, 16) + "…" : primaryIp}
                    </text>

                    {/* Bottom telemetry strip: port count + live counters */}
                    <text x="-59" y="21" fontSize="9" fill="var(--text-faint)" className="mono">
                      {node.interfaces.length}p · {node.type.replace("_", " ")}
                    </text>
                    {nm && nm.packets_tx + nm.packets_rx + nm.packets_forwarded > 0 && (
                      <text x="61" y="21" textAnchor="end" fontSize="9" fill="var(--ok)" className="mono">
                        {nm.packets_tx + nm.packets_rx + nm.packets_forwarded}p
                      </text>
                    )}

                    {/* Drop indicator badge */}
                    {isDropNode && (
                      <g transform="translate(0, -39)">
                        <rect x="-32" y="-8" width="64" height="16" rx="3" fill="var(--err)" />
                        <text x="0" y="3" textAnchor="middle" fontSize="9" fontWeight="700" fill="#fff" className="mono">
                          DROP HERE
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>
        )}

        {/* FLOATING LIVE PACKET TRACE STRIP */}
        {activeTrace && (
          <div className="trace-banner mono">
            <span className={`pill ${activeTrace.delivered ? "ok" : "err"}`}>
              {activeTrace.delivered
                ? `${tr.deliveredLabel} ${(activeTrace.total_latency_us / 1000).toFixed(2)}ms`
                : `${tr.droppedAtLabel} ${activeTrace.drop_node ?? "?"}`}
            </span>
            <span>
              {activeTrace.hops.map((h, i) => (
                <React.Fragment key={i}>
                  {i > 0 && <span style={{ color: "var(--text-faint)" }}> → </span>}
                  <span style={{ color: h.action.startsWith("dropped") ? "var(--err)" : "var(--text)" }}>
                    {h.node_id}
                    {h.hop_latency_us > 0 ? `(${(h.hop_latency_us / 1000).toFixed(1)}ms)` : ""}
                  </span>
                </React.Fragment>
              ))}
            </span>
            {activeTrace.blocking_firewall_rule && (
              <span className="pill err">FW RULE: {activeTrace.blocking_firewall_rule}</span>
            )}
          </div>
        )}

        {/* MINIMAP */}
        {topology && topology.nodes.length > 0 && (() => {
          const coords = topology.nodes.map((n) => nodeCoords.get(n.id) ?? { x: 100, y: 100 });
          const minX = Math.min(0, ...coords.map((p) => p.x - 90));
          const minY = Math.min(0, ...coords.map((p) => p.y - 70));
          const maxX = Math.max(920, ...coords.map((p) => p.x + 90));
          const maxY = Math.max(560, ...coords.map((p) => p.y + 70));
          return (
            <svg className="minimap" viewBox={`${minX} ${minY} ${maxX - minX} ${maxY - minY}`}>
              {topology.links.map((l) => {
                const a = nodeCoords.get(l.source.split(":")[0]);
                const b = nodeCoords.get(l.target.split(":")[0]);
                if (!a || !b) return null;
                return (
                  <line
                    key={l.id}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke={l.up ? "#526175" : "#ef4444"}
                    strokeWidth="4"
                  />
                );
              })}
              {topology.nodes.map((n) => {
                const p = nodeCoords.get(n.id) ?? { x: 100, y: 100 };
                return (
                  <rect
                    key={n.id}
                    x={p.x - 14}
                    y={p.y - 9}
                    width="28"
                    height="18"
                    rx="3"
                    fill={selectedNodes.includes(n.id) ? "#22d3ee" : deviceAccentColor(n.type)}
                  />
                );
              })}
            </svg>
          );
        })()}

        {/* CONTEXT MENU */}
        {ctxMenu && (
          <div className="context-menu" style={{ left: ctxMenu.x, top: ctxMenu.y }}>
            {ctxMenu.kind === "node" ? (
              <>
                <button onClick={() => onOpenTerminal(ctxMenu.id)}>{tr.ctxOpenTerminal} <span className="mono" style={{ color: "var(--text-faint)" }}>2×Click</span></button>
                <button onClick={() => onSetConnectFrom(ctxMenu.id)}>{tr.ctxWireLink} <span className="mono" style={{ color: "var(--text-faint)" }}>C</span></button>
                <button onClick={() => onTraceFromNode(ctxMenu.id)}>{tr.ctxTraceHere}</button>
                <button onClick={() => onToggleNodePower(ctxMenu.id)}>{tr.ctxTogglePower}</button>
                <button style={{ color: "var(--err)" }} onClick={() => onDeleteNode(ctxMenu.id)}>{tr.ctxDeleteNode}</button>
              </>
            ) : (
              <>
                <button onClick={() => onToggleLinkUp(ctxMenu.id)}>{tr.ctxToggleLinkUp}</button>
                <button style={{ color: "var(--err)" }} onClick={() => onDeleteLink(ctxMenu.id)}>{tr.ctxDeleteLink}</button>
              </>
            )}
          </div>
        )}
      </div>
    </main>
  );
};
