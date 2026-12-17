import React, { useEffect, useState } from "react";
import {
  api,
  CaptureStats,
  formatHexDump,
  ParsedPacket,
  SimEventEntry,
  SimMetrics,
  TopologySpec,
} from "../api";
import { useI18n } from "../i18n";

export type BottomTab = "terminal" | "packets" | "yaml" | "events";

interface Props {
  activeLabId: string | null;
  topology: TopologySpec | null;
  metrics: SimMetrics | null;
  bottomTab: BottomTab;
  termNodeId: string;
  packets: ParsedPacket[];
  packetStats: CaptureStats | null;
  packetFilter: string;
  events: SimEventEntry[];
  latencySeries: Array<{ t: number; ms: number }>;
  statusMessage: string;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onSetBottomTab: (t: BottomTab) => void;
  onSetTermNodeId: (id: string) => void;
  onSetPacketFilter: (f: string) => void;
  onApplyPacketFilter: (f: string) => void;
  onRefresh: () => void;
  onStatus: (msg: string) => void;
}

export const BottomDock: React.FC<Props> = ({
  activeLabId,
  topology,
  metrics,
  bottomTab,
  termNodeId,
  packets,
  packetStats,
  packetFilter,
  events,
  latencySeries,
  statusMessage,
  collapsed,
  onToggleCollapse,
  onSetBottomTab,
  onSetTermNodeId,
  onSetPacketFilter,
  onApplyPacketFilter,
  onRefresh,
  onStatus,
}) => {
  const { tr } = useI18n();
  // Multi-node per-node terminal scrollbacks
  const [termBuffers, setTermBuffers] = useState<Record<string, string>>({});
  const [termInput, setTermInput] = useState("");
  const [termHistory, setTermHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);

  const [selectedPacket, setSelectedPacket] = useState<ParsedPacket | null>(null);
  const [yamlDraft, setYamlDraft] = useState("");
  const [yamlError, setYamlError] = useState<string | null>(null);

  useEffect(() => {
    if (bottomTab === "yaml" && activeLabId) {
      api
        .getTopologyYaml(activeLabId)
        .then((y) => {
          setYamlDraft(y);
          setYamlError(null);
        })
        .catch((e) => setYamlError(String(e)));
    }
  }, [bottomTab, activeLabId, topology]);

  const runCmd = async (cmdRaw: string) => {
    const cmd = cmdRaw.trim();
    if (!activeLabId || !termNodeId || !cmd) return;
    if (cmd === "clear") {
      setTermBuffers((prev) => ({ ...prev, [termNodeId]: "" }));
      setTermInput("");
      return;
    }
    setTermHistory((h) => [cmd, ...h.slice(0, 49)]);
    setHistIdx(-1);
    setTermInput("");
    try {
      const res = await api.execNode(activeLabId, termNodeId, cmd);
      const entry = `$ ${cmd}\n${res.stdout}${res.stderr}`;
      setTermBuffers((prev) => ({ ...prev, [termNodeId]: (prev[termNodeId] ?? "") + entry }));
      onRefresh();
    } catch (e) {
      setTermBuffers((prev) => ({
        ...prev,
        [termNodeId]: (prev[termNodeId] ?? "") + `$ ${cmd}\nERROR: ${String(e)}\n`,
      }));
    }
  };

  const selectOrExpandTab = (tab: BottomTab) => {
    if (collapsed) {
      onSetBottomTab(tab);
      onToggleCollapse();
    } else if (bottomTab === tab) {
      onToggleCollapse();
    } else {
      onSetBottomTab(tab);
    }
  };

  const FILTER_CHIPS = [
    { label: tr.filterAll, expr: "" },
    { label: "HTTP", expr: "protocol == HTTP" },
    { label: "DNS", expr: "protocol == DNS" },
    { label: "ICMP", expr: "protocol == ICMP" },
    { label: "TCP", expr: "protocol == TCP" },
    { label: "> 512B", expr: "packet.size > 512" },
  ];

  return (
    <section className="bottom-dock">
      <div className="tabs-bar">
        <button className={`tab-btn ${!collapsed && bottomTab === "terminal" ? "active" : ""}`} onClick={() => selectOrExpandTab("terminal")}>
          {tr.tabConsole}
        </button>
        <button className={`tab-btn ${!collapsed && bottomTab === "packets" ? "active" : ""}`} onClick={() => selectOrExpandTab("packets")}>
          {tr.tabPackets} ({packets.length})
        </button>
        <button className={`tab-btn ${!collapsed && bottomTab === "yaml" ? "active" : ""}`} onClick={() => selectOrExpandTab("yaml")}>
          {tr.tabYaml}
        </button>
        <button className={`tab-btn ${!collapsed && bottomTab === "events" ? "active" : ""}`} onClick={() => selectOrExpandTab("events")}>
          {tr.tabEvents} ({events.length})
        </button>

        <div className="mono" style={{ marginInlineStart: "auto", display: "flex", gap: 8, alignItems: "center", fontSize: 11, color: "var(--text-dim)" }}>
          <span style={{ maxWidth: 320, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {statusMessage}
          </span>
          {metrics && (
            <span className="pill">
              {(metrics.clock.now_us / 1000).toFixed(1)}ms · TX {metrics.total_packets_sent} · OK {metrics.total_packets_delivered}
              {metrics.total_packets_dropped > 0 ? ` · DROP ${metrics.total_packets_dropped}` : ""}
            </span>
          )}
          <button
            className="btn ghost"
            style={{ padding: "2px 6px", fontSize: 11 }}
            onClick={onToggleCollapse}
            title={tr.toggleDock}
          >
            {collapsed ? "▴" : "▾"}
          </button>
        </div>
      </div>

      {!collapsed && <div className="dock-body">
        {/* TAB 1: MULTI-NODE ISOLATED TERMINAL */}
        {bottomTab === "terminal" && (
          <div style={{ display: "flex", flexDirection: "column", height: "100%", gap: 6 }}>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                runCmd(termInput);
              }}
              style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}
            >
              <span className="pill accent">{tr.isolatedSimConsole}</span>
              <select className="inp mono" value={termNodeId} onChange={(e) => onSetTermNodeId(e.target.value)}>
                {topology?.nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.id} ({n.type})
                  </option>
                ))}
              </select>
              <input
                className="inp mono"
                style={{ flex: 1, minWidth: 220 }}
                placeholder={tr.consolePlaceholder}
                value={termInput}
                onChange={(e) => setTermInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "ArrowUp" && termHistory.length > 0) {
                    const next = Math.min(termHistory.length - 1, histIdx + 1);
                    setHistIdx(next);
                    setTermInput(termHistory[next]);
                  } else if (e.key === "ArrowDown" && histIdx > 0) {
                    const next = histIdx - 1;
                    setHistIdx(next);
                    setTermInput(termHistory[next]);
                  }
                }}
              />
              <button className="btn primary" type="submit">{tr.runCmd}</button>
              <div className="btn-group">
                {["ip addr", "ip route", "tcpdump -c 10", "conntrack", "help"].map((q) => (
                  <button key={q} type="button" onClick={() => runCmd(q)}>{q}</button>
                ))}
              </div>
              <button
                className="btn"
                type="button"
                onClick={() => setTermBuffers((p) => ({ ...p, [termNodeId]: "" }))}
              >
                {tr.clear}
              </button>
            </form>
            <div className="terminal-screen mono">
              {termBuffers[termNodeId] || `[${termNodeId || "no-node"}] ${tr.consoleReadyMsg}`}
            </div>
          </div>
        )}

        {/* TAB 2: WIRESHARK-GRADE PACKET INSPECTOR */}
        {bottomTab === "packets" && activeLabId && (
          <div style={{ display: "grid", gridTemplateColumns: "1.45fr 1fr", gap: 10, height: "100%" }}>
            <div style={{ display: "flex", flexDirection: "column", minHeight: 0, gap: 5 }}>
              <div style={{ display: "flex", gap: 5, alignItems: "center", flexWrap: "wrap" }}>
                <input
                  className="inp mono"
                  style={{ flex: 1, minWidth: 180 }}
                  placeholder="Filter DSL: ip.src == 10.0.1.2 && protocol == HTTP"
                  value={packetFilter}
                  onChange={(e) => onSetPacketFilter(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") onApplyPacketFilter(packetFilter);
                  }}
                />
                <button className="btn primary" onClick={() => onApplyPacketFilter(packetFilter)}>
                  {tr.filterBtn}
                </button>
                <div className="btn-group">
                  {FILTER_CHIPS.map((c) => (
                    <button
                      key={c.label}
                      className={packetFilter === c.expr ? "active" : ""}
                      onClick={() => onApplyPacketFilter(c.expr)}
                    >
                      {c.label}
                    </button>
                  ))}
                </div>
                <button className="btn ok" onClick={() => api.startCapture(activeLabId).then(onRefresh)}>{tr.rec}</button>
                <button className="btn danger" onClick={() => api.stopCapture(activeLabId).then(onRefresh)}>{tr.stop}</button>
                <label className="btn" style={{ cursor: "pointer" }} title={tr.importBtn}>
                  {tr.importBtn}
                  <input
                    type="file"
                    accept=".pcap,.pcapng,.cap"
                    style={{ display: "none" }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      try {
                        const res = await api.importPackets(activeLabId, f);
                        onStatus(`${tr.importBtn}: ${res.imported} (${res.format})`);
                        onRefresh();
                      } catch (err) {
                        onStatus(String(err));
                      }
                      e.target.value = "";
                    }}
                  />
                </label>
                {(["pcap", "pcapng", "csv"] as const).map((fmt) => (
                  <button
                    key={fmt}
                    className="btn"
                    onClick={async () => {
                      try {
                        await api.downloadFile(api.exportPacketsUrl(activeLabId, fmt), `${activeLabId}-packets.${fmt}`);
                      } catch (err) {
                        onStatus(String(err));
                      }
                    }}
                  >
                    {fmt.toUpperCase()}
                  </button>
                ))}
              </div>

              {packetStats && Object.keys(packetStats.protocol_distribution).length > 0 && (
                <div style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 10.5, flexWrap: "wrap" }} className="mono">
                  {Object.entries(packetStats.protocol_distribution).map(([k, v]) => (
                    <span key={k} className={`proto-tag proto-${k}`}>{k}: {v}</span>
                  ))}
                  {(packetStats.tcp_streams?.length ?? 0) > 0 && (
                    <span className="pill">{tr.tcpStreams}: {packetStats.tcp_streams?.length}</span>
                  )}
                  {(packetStats.dns_transactions?.length ?? 0) > 0 && (
                    <span className="pill">{tr.dnsTx}: {packetStats.dns_transactions?.length}</span>
                  )}
                  {(packetStats.plugin_annotations?.length ?? 0) > 0 && (
                    <span className="pill accent">
                      {tr.pluginNotes}: {packetStats.plugin_annotations?.length}
                    </span>
                  )}
                  {packetStats.dropped_backpressure > 0 && (
                    <span className="pill warn">{tr.backpressureDrops}: {packetStats.dropped_backpressure}</span>
                  )}
                </div>
              )}

              <div style={{ flex: 1, overflow: "auto", border: "1px solid var(--border)", borderRadius: 4 }}>
                {packets.length === 0 ? (
                  <div className="empty-box" style={{ border: "none" }}>
                    {tr.emptyPackets}
                  </div>
                ) : (
                  <table className="grid-table mono">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>{tr.colTimeMs}</th>
                        <th>{tr.colTap}</th>
                        <th>{tr.colProto}</th>
                        <th>{tr.colSource}</th>
                        <th>{tr.colDest}</th>
                        <th>{tr.colLen}</th>
                        <th>{tr.colInfo}</th>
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
                          <td><span className={`proto-tag proto-${p.protocol}`}>{p.protocol}</span></td>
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

            <div style={{ overflow: "auto", borderInlineStart: "1px solid var(--border)", paddingInlineStart: 10 }}>
              {selectedPacket ? (
                <>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 6 }}>
                    <strong className="mono">{tr.frameLabel} #{selectedPacket.id}</strong>
                    <span className={`proto-tag proto-${selectedPacket.protocol}`}>{selectedPacket.protocol}</span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-dim)" }}>{selectedPacket.size} {tr.bytesUnit}</span>
                    {selectedPacket.encrypted && <span className="pill warn">{tr.encrypted}</span>}
                  </div>
                  {selectedPacket.layers.map((layer, idx) => (
                    <details key={idx} open={idx >= selectedPacket.layers.length - 2} style={{ marginBottom: 4 }}>
                      <summary style={{ cursor: "pointer", fontWeight: 600, color: "var(--accent)", fontSize: 11.5 }}>
                        {layer.name}
                      </summary>
                      <div style={{ paddingLeft: 12, marginTop: 2 }}>
                        {layer.fields.map((f, fi) => (
                          <div key={fi} className="mono" style={{ fontSize: 11 }}>
                            <span style={{ color: "var(--text-dim)" }}>{f.name}:</span> {f.value}
                          </div>
                        ))}
                      </div>
                    </details>
                  ))}
                  <div className="sec-hdr"><span>{tr.rawHexAscii}</span></div>
                  <pre className="mono" style={{ fontSize: 10.5, margin: 0, lineHeight: 1.4 }}>{formatHexDump(selectedPacket.raw)}</pre>
                </>
              ) : (
                <div className="empty-box">{tr.selectPacketHint}</div>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: LIVE YAML MANIFEST EDITOR */}
        {bottomTab === "yaml" && activeLabId && (
          <div style={{ display: "flex", flexDirection: "column", height: "100%", gap: 6 }}>
            <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <span className="pill mono">version: "1" YAML</span>
              <button
                className="btn primary"
                onClick={async () => {
                  try {
                    await api.applyTopologyYaml(activeLabId, yamlDraft);
                    setYamlError(null);
                    onStatus(tr.applyYamlLive);
                    onRefresh();
                  } catch (e) {
                    setYamlError(String(e));
                  }
                }}
              >
                {tr.applyYamlLive}
              </button>
              <a
                className="btn"
                href={`data:text/yaml;charset=utf-8,${encodeURIComponent(yamlDraft)}`}
                download={`${topology?.project.name ?? "network"}.yaml`}
              >
                {tr.downloadYaml}
              </a>
              {yamlError && <span className="pill err">{yamlError}</span>}
            </div>
            <textarea
              className="inp mono"
              style={{ flex: 1, width: "100%", fontSize: 11.5, resize: "none" }}
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
            />
          </div>
        )}

        {/* TAB 4: LIVE EVENTS & CALIBRATED TELEMETRY */}
        {bottomTab === "events" && (
          <div style={{ display: "grid", gridTemplateColumns: "1.45fr 1fr", gap: 10, height: "100%" }}>
            <div style={{ overflow: "auto", border: "1px solid var(--border)", borderRadius: 4 }}>
              {events.length === 0 ? (
                <div className="empty-box" style={{ border: "none" }}>{tr.emptyEvents}</div>
              ) : (
                <table className="grid-table mono">
                  <thead>
                    <tr><th>{tr.colSeq}</th><th>{tr.colClockMs}</th><th>{tr.colCategory}</th><th>{tr.colMessage}</th></tr>
                  </thead>
                  <tbody>
                    {events.slice().reverse().map((ev) => (
                      <tr key={ev.seq}>
                        <td>{ev.seq}</td>
                        <td>{(ev.timestamp_us / 1000).toFixed(2)}</td>
                        <td><span className="pill">{ev.category}</span></td>
                        <td>{ev.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div style={{ borderInlineStart: "1px solid var(--border)", paddingInlineStart: 10 }}>
              <div className="sec-hdr" style={{ marginTop: 0 }}><span>{tr.liveWsLatency}</span></div>
              {latencySeries.length < 2 ? (
                <div className="empty-box">{tr.emptyLatency}</div>
              ) : (
                <svg width="100%" height="148" viewBox="0 0 340 148" style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 4 }}>
                  {(() => {
                    const maxV = Math.max(...latencySeries.map((p) => p.ms), 1);
                    const pts = latencySeries
                      .map((p, i) => `${(i / (latencySeries.length - 1)) * 316 + 12},${126 - (p.ms / maxV) * 96}`)
                      .join(" ");
                    return (
                      <>
                        <line x1="12" y1="30" x2="328" y2="30" stroke="var(--border)" strokeDasharray="3 3" />
                        <line x1="12" y1="78" x2="328" y2="78" stroke="var(--border)" strokeDasharray="3 3" />
                        <line x1="12" y1="126" x2="328" y2="126" stroke="var(--border)" />
                        <polyline fill="none" stroke="var(--accent)" strokeWidth="2" points={pts} />
                        <text x="12" y="18" fontSize="10" fill="var(--text-dim)" className="mono">
                          peak {maxV.toFixed(2)} ms · latest {latencySeries[latencySeries.length - 1].ms.toFixed(2)} ms
                        </text>
                      </>
                    );
                  })()}
                </svg>
              )}
            </div>
          </div>
        )}
      </div>}
    </section>
  );
};
