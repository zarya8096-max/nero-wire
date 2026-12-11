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

export type BottomTab = "terminal" | "packets" | "yaml" | "events";

const FILTER_CHIPS = [
  { label: "All", expr: "" },
  { label: "HTTP", expr: "protocol == HTTP" },
  { label: "DNS", expr: "protocol == DNS" },
  { label: "ICMP", expr: "protocol == ICMP" },
  { label: "TCP", expr: "protocol == TCP" },
  { label: "> 512B", expr: "packet.size > 512" },
];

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
  onRefresh,
  onStatus,
}) => {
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

  return (
    <section className="bottom-dock">
      <div className="tabs-bar">
        <button className={`tab-btn ${!collapsed && bottomTab === "terminal" ? "active" : ""}`} onClick={() => selectOrExpandTab("terminal")}>
          Console
        </button>
        <button className={`tab-btn ${!collapsed && bottomTab === "packets" ? "active" : ""}`} onClick={() => selectOrExpandTab("packets")}>
          Packets ({packets.length})
        </button>
        <button className={`tab-btn ${!collapsed && bottomTab === "yaml" ? "active" : ""}`} onClick={() => selectOrExpandTab("yaml")}>
          YAML
        </button>
        <button className={`tab-btn ${!collapsed && bottomTab === "events" ? "active" : ""}`} onClick={() => selectOrExpandTab("events")}>
          Events ({events.length})
        </button>

        <div className="mono" style={{ marginLeft: "auto", display: "flex", gap: 8, alignItems: "center", fontSize: 11, color: "var(--text-dim)" }}>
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
            title={collapsed ? "Expand drawer (`)" : "Minimize drawer (`)"}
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
              <span className="pill accent mono">ISOLATED SIM CONSOLE</span>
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
                placeholder="ping | mtr | iperf3 -c <host> | nc -zv <host> 80 | tcpdump | ip addr/link/route | bridge fdb | conntrack | curl -i | dig | help"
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
              <button className="btn primary" type="submit">Run</button>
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
                Clear
              </button>
            </form>
            <div className="terminal-screen mono">
              {termBuffers[termNodeId] ||
                `[${termNodeId || "no-node"}] Ready. Simulated network console is strictly isolated from host OS shell. Type 'help' to list commands.`}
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
                  onKeyDown={(e) => { if (e.key === "Enter") onRefresh(); }}
                />
                <button className="btn primary" onClick={onRefresh}>Filter</button>
                <div className="btn-group">
                  {FILTER_CHIPS.map((c) => (
                    <button
                      key={c.label}
                      className={packetFilter === c.expr ? "active" : ""}
                      onClick={() => {
                        onSetPacketFilter(c.expr);
                      }}
                    >
                      {c.label}
                    </button>
                  ))}
                </div>
                <button className="btn ok" onClick={() => api.startCapture(activeLabId).then(onRefresh)}>Rec</button>
                <button className="btn danger" onClick={() => api.stopCapture(activeLabId).then(onRefresh)}>Stop</button>
                <label className="btn" style={{ cursor: "pointer" }} title="Import .pcap or .pcapng capture file">
                  Import
                  <input
                    type="file"
                    accept=".pcap,.pcapng,.cap"
                    style={{ display: "none" }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      try {
                        const res = await api.importPackets(activeLabId, f);
                        onStatus(`Imported ${res.imported} packets (${res.format}) from ${f.name}`);
                        onRefresh();
                      } catch (err) {
                        onStatus(`Import failed: ${String(err)}`);
                      }
                      e.target.value = "";
                    }}
                  />
                </label>
                <a className="btn" href={api.exportPacketsUrl(activeLabId, "pcap")}>PCAP</a>
                <a className="btn" href={api.exportPacketsUrl(activeLabId, "pcapng")}>PCAPNG</a>
                <a className="btn" href={api.exportPacketsUrl(activeLabId, "csv")}>CSV</a>
              </div>

              {packetStats && Object.keys(packetStats.protocol_distribution).length > 0 && (
                <div style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 10.5, flexWrap: "wrap" }} className="mono">
                  {Object.entries(packetStats.protocol_distribution).map(([k, v]) => (
                    <span key={k} className={`proto-tag proto-${k}`}>{k}: {v}</span>
                  ))}
                  {(packetStats.tcp_streams?.length ?? 0) > 0 && (
                    <span className="pill">TCP Streams: {packetStats.tcp_streams?.length}</span>
                  )}
                  {(packetStats.dns_transactions?.length ?? 0) > 0 && (
                    <span className="pill">DNS Tx: {packetStats.dns_transactions?.length}</span>
                  )}
                  {(packetStats.plugin_annotations?.length ?? 0) > 0 && (
                    <span className="pill accent">
                      Plugins: {packetStats.plugin_annotations?.length} notes
                    </span>
                  )}
                  {packetStats.dropped_backpressure > 0 && (
                    <span className="pill warn">Backpressure Drops: {packetStats.dropped_backpressure}</span>
                  )}
                </div>
              )}

              <div style={{ flex: 1, overflow: "auto", border: "1px solid var(--border)", borderRadius: 4 }}>
                {packets.length === 0 ? (
                  <div className="empty-box" style={{ border: "none" }}>
                    No captured packets match filter. Send a packet trace, ping, or HTTP request to inspect live binary frames.
                  </div>
                ) : (
                  <table className="grid-table mono">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>Time(ms)</th>
                        <th>Tap</th>
                        <th>Proto</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Len</th>
                        <th>Info</th>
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

            <div style={{ overflow: "auto", borderLeft: "1px solid var(--border)", paddingLeft: 10 }}>
              {selectedPacket ? (
                <>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 6 }}>
                    <strong className="mono">Frame #{selectedPacket.id}</strong>
                    <span className={`proto-tag proto-${selectedPacket.protocol}`}>{selectedPacket.protocol}</span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-dim)" }}>{selectedPacket.size} bytes</span>
                    {selectedPacket.encrypted && <span className="pill warn">ENCRYPTED</span>}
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
                  <div className="sec-hdr"><span>Raw Hexadecimal & ASCII</span></div>
                  <pre className="mono" style={{ fontSize: 10.5, margin: 0, lineHeight: 1.4 }}>{formatHexDump(selectedPacket.raw)}</pre>
                </>
              ) : (
                <div className="empty-box">Select a captured frame row to inspect its protocol header tree and raw hexadecimal dump.</div>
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
                    onStatus("Applied YAML manifest to live engine");
                    onRefresh();
                  } catch (e) {
                    setYamlError(String(e));
                  }
                }}
              >
                Apply YAML Live
              </button>
              <a
                className="btn"
                href={`data:text/yaml;charset=utf-8,${encodeURIComponent(yamlDraft)}`}
                download={`${topology?.project.name ?? "network"}.yaml`}
              >
                Download .yaml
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
                <div className="empty-box" style={{ border: "none" }}>No simulation events recorded yet.</div>
              ) : (
                <table className="grid-table mono">
                  <thead>
                    <tr><th>Seq</th><th>Clock(ms)</th><th>Category</th><th>Message</th></tr>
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

            <div style={{ borderLeft: "1px solid var(--border)", paddingLeft: 10 }}>
              <div className="sec-hdr" style={{ marginTop: 0 }}><span>Live WebSocket Link Latency (ms)</span></div>
              {latencySeries.length < 2 ? (
                <div className="empty-box">No live samples yet — send packets or run a benchmark to populate real telemetry.</div>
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
