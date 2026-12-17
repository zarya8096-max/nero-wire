import React, { useEffect, useState } from "react";
import {
  api,
  BenchmarkComparison,
  BenchmarkReport,
  ChaosReport,
  DiagnoseResponse,
  LinkSpec,
  NodeSpec,
  SimMetrics,
  TopologySpec,
} from "../api";
import { DeviceGlyph } from "./DeviceGlyph";
import { useI18n } from "../i18n";

export type RightTab = "inspector" | "doctor" | "bench" | "chaos";

const LINK_PRESETS: Array<{
  label: string;
  bandwidth: string;
  latency: string;
  jitter: string;
  packet_loss: string;
  mtu: number;
}> = [
  { label: "1G LAN", bandwidth: "1gbps", latency: "1ms", jitter: "0ms", packet_loss: "0%", mtu: 1500 },
  { label: "Home 100M", bandwidth: "100mbps", latency: "12ms", jitter: "3ms", packet_loss: "0%", mtu: 1500 },
  { label: "4G LTE", bandwidth: "35mbps", latency: "45ms", jitter: "15ms", packet_loss: "0.8%", mtu: 1500 },
  { label: "GEO Sat", bandwidth: "25mbps", latency: "300ms", jitter: "25ms", packet_loss: "0.5%", mtu: 1500 },
  { label: "Unstable", bandwidth: "10mbps", latency: "120ms", jitter: "50ms", packet_loss: "6%", mtu: 1500 },
  { label: "VPN MTU", bandwidth: "100mbps", latency: "25ms", jitter: "5ms", packet_loss: "0%", mtu: 1420 },
];

const DEFAULT_CHAOS_YAML = `scenario:
  name: link-impairment-recovery
  duration: 30s
  probe_interval: 5s
  events:
    - at: 5s
      action: set_latency
      link: link-01
      value: 180ms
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

interface Props {
  activeLabId: string | null;
  topology: TopologySpec | null;
  metrics: SimMetrics | null;
  rightTab: RightTab;
  selectedNode: NodeSpec | null;
  selectedLink: LinkSpec | null;
  snapshots: Array<{ id: string; label: string; virtual_clock_us: number }>;
  diagSrc: string;
  diagDst: string;
  onSetRightTab: (t: RightTab) => void;
  onSetDiagSrc: (s: string) => void;
  onSetDiagDst: (d: string) => void;
  onRefresh: () => void;
  onStatus: (msg: string) => void;
  onStartConnect: (nodeId: string) => void;
}

export const RightPanels: React.FC<Props> = ({
  activeLabId,
  topology,
  metrics,
  rightTab,
  selectedNode,
  selectedLink,
  snapshots,
  diagSrc,
  diagDst,
  onSetRightTab,
  onSetDiagSrc,
  onSetDiagDst,
  onRefresh,
  onStatus,
  onStartConnect,
}) => {
  const { tr } = useI18n();
  // Link editor draft
  const [linkDraft, setLinkDraft] = useState<{
    bandwidth: string;
    latency: string;
    jitter: string;
    packet_loss: string;
    mtu: number;
    up: boolean;
  } | null>(null);

  // Inline Route & Firewall builders
  const [newRouteDst, setNewRouteDst] = useState("0.0.0.0/0");
  const [newRouteGw, setNewRouteGw] = useState("");
  const [newFwId, setNewFwId] = useState("deny-port");
  const [newFwChain, setNewFwChain] = useState("forward");
  const [newFwAction, setNewFwAction] = useState("deny");
  const [newFwProto, setNewFwProto] = useState("tcp");
  const [newFwPort, setNewFwPort] = useState("80");

  // Doctor state
  const [diagProto, setDiagProto] = useState("icmp");
  const [diagPort, setDiagPort] = useState("");
  const [doctorRes, setDoctorRes] = useState<DiagnoseResponse | null>(null);
  const [busy, setBusy] = useState(false);

  // Benchmark state
  const [benchIters, setBenchIters] = useState(25);
  const [benchHistory, setBenchHistory] = useState<BenchmarkReport[]>([]);
  const [benchComparison, setBenchComparison] = useState<BenchmarkComparison | null>(null);

  // Chaos state
  const [chaosYaml, setChaosYaml] = useState(DEFAULT_CHAOS_YAML);
  const [chaosRes, setChaosRes] = useState<ChaosReport | null>(null);

  useEffect(() => {
    if (selectedLink) {
      setLinkDraft({
        bandwidth: selectedLink.bandwidth,
        latency: selectedLink.latency,
        jitter: selectedLink.jitter,
        packet_loss: selectedLink.packet_loss,
        mtu: selectedLink.mtu,
        up: selectedLink.up,
      });
    } else {
      setLinkDraft(null);
    }
  }, [selectedLink]);

  // Reset tab results & load benchmark history when active lab switches
  useEffect(() => {
    setDoctorRes(null);
    setBenchComparison(null);
    setChaosRes(null);
    if (!activeLabId) {
      setBenchHistory([]);
      setChaosYaml(DEFAULT_CHAOS_YAML);
      return;
    }
    const firstLink = topology?.links[0]?.id ?? "link-01";
    setChaosYaml(firstLink !== "link-01" ? DEFAULT_CHAOS_YAML.replaceAll("link: link-01", `link: ${firstLink}`) : DEFAULT_CHAOS_YAML);
    api
      .listBenchmarks(activeLabId)
      .then((res) => {
        setBenchHistory(res.runs ?? []);
        setBenchComparison(res.latest_comparison ?? null);
      })
      .catch(() => setBenchHistory([]));
  }, [activeLabId]);

  // Auto-sync first real link ID when links appear on an existing lab
  useEffect(() => {
    if (topology && topology.links.length > 0) {
      const firstLink = topology.links[0].id;
      setChaosYaml((prev) =>
        prev.includes("link: link-01") && firstLink !== "link-01"
          ? prev.replaceAll("link: link-01", `link: ${firstLink}`)
          : prev
      );
    }
  }, [topology?.links[0]?.id]);

  const latestBench = benchHistory[0] ?? null;
  const selNodeMetric = selectedNode ? metrics?.nodes.find((n) => n.node_id === selectedNode.id) : null;
  const selLinkMetric = selectedLink ? metrics?.links.find((l) => l.link_id === selectedLink.id) : null;

  return (
    <aside className="sidebar-right">
      <div className="tabs-bar">
        <button className={`tab-btn ${rightTab === "inspector" ? "active" : ""}`} onClick={() => onSetRightTab("inspector")}>
          {tr.tabInspector}
        </button>
        <button className={`tab-btn ${rightTab === "doctor" ? "active" : ""}`} onClick={() => onSetRightTab("doctor")}>
          {tr.tabDoctor}
        </button>
        <button className={`tab-btn ${rightTab === "bench" ? "active" : ""}`} onClick={() => onSetRightTab("bench")}>
          {tr.tabBenchmark}
        </button>
        <button className={`tab-btn ${rightTab === "chaos" ? "active" : ""}`} onClick={() => onSetRightTab("chaos")}>
          {tr.tabChaos}
        </button>
      </div>

      <div className="panel-scroll">
        {/* TAB 1: NODE & LINK INSPECTOR */}
        {rightTab === "inspector" && (
          <>
            {selectedNode && activeLabId ? (
              <div>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <DeviceGlyph type={selectedNode.type} size={20} />
                    <div>
                      <div className="mono" style={{ fontWeight: 700, fontSize: 13 }}>{selectedNode.id}</div>
                      <div style={{ fontSize: 10.5, color: "var(--text-dim)" }}>{selectedNode.type}</div>
                    </div>
                  </div>
                  <span className={`pill ${selectedNode.enabled ? "ok" : "err"}`}>
                    <span className={`led ${selectedNode.enabled ? "ok" : "err"}`} />
                    {selectedNode.enabled ? tr.online : tr.offline}
                  </span>
                </div>

                <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
                  <button className="btn" onClick={() => onStartConnect(selectedNode.id)}>{tr.wireLinkBtn}</button>
                  <button
                    className={`btn ${selectedNode.enabled ? "danger" : "ok"}`}
                    onClick={async () => {
                      await api.patchNode(activeLabId, selectedNode.id, { enabled: !selectedNode.enabled });
                      onStatus(`${selectedNode.id}: ${selectedNode.enabled ? tr.offline : tr.online}`);
                      onRefresh();
                    }}
                  >
                    {selectedNode.enabled ? tr.powerOff : tr.powerOn}
                  </button>
                </div>

                {selNodeMetric && (
                  <div className="kpi-grid">
                    <div className="kpi-cell">
                      <div className="kpi-label">{tr.txRxFwd}</div>
                      <div className="kpi-value mono" style={{ fontSize: 12.5 }}>
                        {selNodeMetric.packets_tx} / {selNodeMetric.packets_rx} / {selNodeMetric.packets_forwarded}
                      </div>
                    </div>
                    <div className="kpi-cell">
                      <div className="kpi-label">{tr.dropsCpu}</div>
                      <div className="kpi-value mono" style={{ fontSize: 12.5, color: selNodeMetric.packets_dropped > 0 ? "var(--err)" : "var(--text)" }}>
                        {selNodeMetric.packets_dropped} · {selNodeMetric.estimated_cpu_percent.toFixed(1)}%
                      </div>
                    </div>
                  </div>
                )}

                <div className="sec-hdr">
                  <span>{tr.interfaces} ({selectedNode.interfaces.length})</span>
                  <button
                    className="btn"
                    style={{ padding: "1px 6px", fontSize: 10.5 }}
                    onClick={async () => {
                      const usedNames = new Set(selectedNode.interfaces.map((i) => i.name));
                      let n = 0;
                      while (usedNames.has(`eth${n}`)) n += 1;
                      const nextName = `eth${n}`;
                      try {
                        await api.patchNode(activeLabId, selectedNode.id, {
                          interfaces: [...selectedNode.interfaces, { name: nextName, mtu: 1500, enabled: true }],
                        });
                        onRefresh();
                      } catch (e) {
                        onStatus(String(e));
                      }
                    }}
                  >
                    + {tr.add}
                  </button>
                </div>
                {selectedNode.interfaces.map((iface, idx) => (
                  <div key={iface.name} style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 4, padding: "5px 7px", marginBottom: 4 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 3 }}>
                      <span className="mono" style={{ fontWeight: 600 }}>{iface.name}</span>
                      <span className="mono" style={{ fontSize: 10, color: "var(--text-faint)" }}>
                        MTU {iface.mtu}{iface.vlan_id ? ` · VLAN ${iface.vlan_id}` : ""}
                      </span>
                    </div>
                    <input
                      key={`${selectedNode.id}:${iface.name}:${iface.address ?? ""}:${iface.ipv6_address ?? ""}`}
                      className="inp mono"
                      style={{ width: "100%", fontSize: 11 }}
                      defaultValue={iface.address ?? iface.ipv6_address ?? ""}
                      placeholder="e.g. 10.0.1.2/24 or fd00:1::2/64"
                      onBlur={async (e) => {
                        const val = e.target.value.trim();
                        const current = iface.address ?? iface.ipv6_address ?? "";
                        if (val === current) return;
                        const updated = selectedNode.interfaces.map((x, i) => {
                          if (i !== idx) return x;
                          if (!val) return { ...x, address: null, ipv6_address: null };
                          if (val.includes(":")) return { ...x, ipv6_address: val, address: null };
                          return { ...x, address: val, ipv6_address: null };
                        });
                        try {
                          await api.patchNode(activeLabId, selectedNode.id, { interfaces: updated });
                          onStatus(`Updated ${selectedNode.id}:${iface.name} address`);
                          onRefresh();
                        } catch (err) {
                          onStatus(String(err));
                        }
                      }}
                    />
                  </div>
                ))}

                {(() => {
                  const globalNodeRoutes = (topology?.routes ?? []).filter((r) => r.node === selectedNode.id);
                  const effectiveRoutes = [
                    ...selectedNode.routes.map((r, i) => ({ r, deleteIndex: i })),
                    ...globalNodeRoutes.map((r, gi) => ({ r, deleteIndex: selectedNode.routes.length + gi })),
                  ];
                  return (
                    <>
                      <div className="sec-hdr"><span>{tr.staticRoutes} ({effectiveRoutes.length})</span></div>
                      {effectiveRoutes.map(({ r, deleteIndex }) => (
                        <div key={`${deleteIndex}-${r.destination}`} className="mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 11, padding: "3px 0", borderBottom: "1px solid var(--border)" }}>
                          <span>{r.destination} via {r.gateway ?? "direct"} (m:{r.metric})</span>
                          <button
                            className="btn danger"
                            style={{ padding: "1px 5px", fontSize: 10 }}
                            onClick={() =>
                              api
                                .deleteRoute(activeLabId, selectedNode.id, deleteIndex)
                                .then(onRefresh)
                                .catch((e) => onStatus(String(e)))
                            }
                          >
                            ×
                          </button>
                        </div>
                      ))}
                    </>
                  );
                })()}
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto", gap: 4, marginTop: 6 }}>
                  <input className="inp mono" value={newRouteDst} onChange={(e) => setNewRouteDst(e.target.value)} placeholder="CIDR" />
                  <input className="inp mono" value={newRouteGw} onChange={(e) => setNewRouteGw(e.target.value)} placeholder="Gateway IP" />
                  <button
                    className="btn"
                    onClick={async () => {
                      if (!newRouteDst) return;
                      try {
                        await api.addRoute(activeLabId, selectedNode.id, {
                          destination: newRouteDst,
                          gateway: newRouteGw || null,
                          metric: 100,
                        });
                        setNewRouteGw("");
                        onRefresh();
                      } catch (e) {
                        onStatus(String(e));
                      }
                    }}
                  >
                    {tr.add}
                  </button>
                </div>

                <div className="sec-hdr"><span>{tr.firewallRules} ({selectedNode.firewall_rules.length})</span></div>
                {selectedNode.firewall_rules.map((r) => (
                  <div key={r.id} className="mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 11, padding: "4px 0", borderBottom: "1px solid var(--border)" }}>
                    <span>
                      <span className={`pill ${r.action === "allow" ? "ok" : "err"}`} style={{ marginInlineEnd: 5 }}>
                        {r.action.toUpperCase()}
                      </span>
                      {r.id} [{r.chain}] ({r.protocol}{typeof r.dst_port === "number" ? `:${r.dst_port}` : ""})
                    </span>
                    <button
                      className="btn danger"
                      style={{ padding: "1px 5px", fontSize: 10 }}
                      onClick={() =>
                        api
                          .deleteFirewallRule(activeLabId, selectedNode.id, r.id)
                          .then(onRefresh)
                          .catch((e) => onStatus(String(e)))
                      }
                    >
                      ×
                    </button>
                  </div>
                ))}
                <div style={{ display: "grid", gridTemplateColumns: "1fr 64px 62px 54px 48px auto", gap: 4, marginTop: 6 }}>
                  <input className="inp mono" value={newFwId} onChange={(e) => setNewFwId(e.target.value)} placeholder="rule-id" />
                  <select className="inp" value={newFwChain} onChange={(e) => setNewFwChain(e.target.value)}>
                    <option value="forward">fwd</option>
                    <option value="input">in</option>
                    <option value="output">out</option>
                  </select>
                  <select className="inp" value={newFwAction} onChange={(e) => setNewFwAction(e.target.value)}>
                    <option value="deny">deny</option>
                    <option value="allow">allow</option>
                    <option value="log">log</option>
                  </select>
                  <select className="inp" value={newFwProto} onChange={(e) => setNewFwProto(e.target.value)}>
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                    <option value="icmp">icmp</option>
                    <option value="any">any</option>
                  </select>
                  <input className="inp mono" value={newFwPort} onChange={(e) => setNewFwPort(e.target.value)} placeholder="port" />
                  <button
                    className="btn"
                    onClick={async () => {
                      const existingIds = new Set(selectedNode.firewall_rules.map((r) => r.id));
                      let candidateId = newFwId.trim() || `rule-${selectedNode.firewall_rules.length + 1}`;
                      let suffix = selectedNode.firewall_rules.length + 1;
                      while (existingIds.has(candidateId)) {
                        candidateId = `${newFwId.trim() || "rule"}-${suffix}`;
                        suffix += 1;
                      }
                      try {
                        await api.addFirewallRule(activeLabId, selectedNode.id, {
                          id: candidateId,
                          chain: newFwChain,
                          action: newFwAction,
                          protocol: newFwProto,
                          dst_port: newFwPort ? Number(newFwPort) : null,
                          priority: 15,
                          stateful: true,
                          enabled: true,
                        });
                        setNewFwId(`rule-${suffix + 1}`);
                        onRefresh();
                      } catch (e) {
                        onStatus(String(e));
                      }
                    }}
                  >
                    {tr.add}
                  </button>
                </div>

                {selectedNode.services.length > 0 && (
                  <>
                    <div className="sec-hdr"><span>{tr.services} ({selectedNode.services.length})</span></div>
                    {selectedNode.services.map((svc, idx) => {
                      const isUp = svc.running !== false;
                      return (
                        <div key={idx} className="mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "4px 6px", background: "var(--bg-surface)", borderRadius: 4, marginBottom: 4, fontSize: 11 }}>
                          <span>{String(svc.kind).toUpperCase()} {svc.port ? `:${svc.port}` : svc.listen_port ? `:${svc.listen_port}` : ""}</span>
                          <button
                            className={`pill ${isUp ? "ok" : "err"}`}
                            style={{ cursor: "pointer", border: "none" }}
                            title="Toggle service state"
                            onClick={async () => {
                              const updatedSvcs = selectedNode.services.map((s, si) =>
                                si === idx ? { ...s, running: !isUp } : s
                              );
                              try {
                                await api.patchNode(activeLabId, selectedNode.id, { services: updatedSvcs });
                                onStatus(`${selectedNode.id}:${svc.kind} ${!isUp ? "started" : "stopped"}`);
                                onRefresh();
                              } catch (e) {
                                onStatus(String(e));
                              }
                            }}
                          >
                            {isUp ? tr.running : tr.stopped}
                          </button>
                        </div>
                      );
                    })}
                  </>
                )}
              </div>
            ) : selectedLink && linkDraft && activeLabId ? (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                  <strong className="mono" style={{ fontSize: 13 }}>{selectedLink.id}</strong>
                  <span className={`pill ${linkDraft.up ? "ok" : "err"}`}>{linkDraft.up ? tr.linkUp : tr.linkDown}</span>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-dim)", marginBottom: 10 }}>
                  {selectedLink.source} ⇄ {selectedLink.target}
                </div>

                {selLinkMetric && (
                  <div className="kpi-grid">
                    <div className="kpi-cell">
                      <div className="kpi-label">{tr.txPackets}</div>
                      <div className="kpi-value mono">{selLinkMetric.packets_transmitted}</div>
                    </div>
                    <div className="kpi-cell">
                      <div className="kpi-label">{tr.lossQueueMtu}</div>
                      <div className="kpi-value mono" style={{ fontSize: 12.5 }}>
                        {selLinkMetric.packets_dropped_loss} / {selLinkMetric.packets_dropped_queue} / {selLinkMetric.packets_dropped_mtu}
                      </div>
                    </div>
                  </div>
                )}

                <div className="sec-hdr"><span>{tr.linkPresets}</span></div>
                <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginBottom: 10 }}>
                  {LINK_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      className="btn"
                      style={{ fontSize: 11, padding: "3px 6px" }}
                      onClick={() =>
                        setLinkDraft({
                          ...linkDraft,
                          bandwidth: p.bandwidth,
                          latency: p.latency,
                          jitter: p.jitter,
                          packet_loss: p.packet_loss,
                          mtu: p.mtu,
                        })
                      }
                    >
                      {p.label}
                    </button>
                  ))}
                </div>

                <div className="sec-hdr"><span>{tr.liveParams}</span></div>
                <div className="kv-row">
                  <label>{tr.bandwidth}</label>
                  <input className="inp mono" value={linkDraft.bandwidth} onChange={(e) => setLinkDraft({ ...linkDraft, bandwidth: e.target.value })} />
                </div>
                <div className="kv-row">
                  <label>{tr.latency}</label>
                  <input className="inp mono" value={linkDraft.latency} onChange={(e) => setLinkDraft({ ...linkDraft, latency: e.target.value })} />
                </div>
                <div className="kv-row">
                  <label>{tr.jitter}</label>
                  <input className="inp mono" value={linkDraft.jitter} onChange={(e) => setLinkDraft({ ...linkDraft, jitter: e.target.value })} />
                </div>
                <div className="kv-row">
                  <label>{tr.packetLoss}</label>
                  <input className="inp mono" value={linkDraft.packet_loss} onChange={(e) => setLinkDraft({ ...linkDraft, packet_loss: e.target.value })} />
                </div>
                <div className="kv-row">
                  <label>{tr.mtuBytes}</label>
                  <input className="inp mono" type="number" value={linkDraft.mtu} onChange={(e) => setLinkDraft({ ...linkDraft, mtu: Number(e.target.value) })} />
                </div>
                <div className="kv-row">
                  <label>{tr.operational}</label>
                  <label style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--text)" }}>
                    <input type="checkbox" checked={linkDraft.up} onChange={(e) => setLinkDraft({ ...linkDraft, up: e.target.checked })} />
                    {tr.linkConnected}
                  </label>
                </div>
                <button
                  className="btn primary"
                  style={{ width: "100%", justifyContent: "center", marginTop: 8 }}
                  onClick={async () => {
                    await api.patchLink(activeLabId, selectedLink.id, linkDraft);
                    onStatus(`${selectedLink.id}: ${tr.applyLive}`);
                    onRefresh();
                  }}
                >
                  {tr.applyLive}
                </button>
              </div>
            ) : (
              <div>
                <div className="empty-box">
                  {tr.emptyInspector}
                </div>
                {snapshots.length > 0 && activeLabId && (
                  <>
                    <div className="sec-hdr"><span>{tr.savedSnapshots} ({snapshots.length})</span></div>
                    {snapshots.map((s) => (
                      <div key={s.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "5px 7px", background: "var(--bg-surface)", borderRadius: 4, marginBottom: 4 }}>
                        <div>
                          <div className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>{s.label}</div>
                          <div className="mono" style={{ fontSize: 10, color: "var(--text-faint)" }}>
                            {s.id} · {(s.virtual_clock_us / 1000).toFixed(1)}ms
                          </div>
                        </div>
                        <button
                          className="btn"
                          onClick={async () => {
                            await api.restoreSnapshot(activeLabId, s.id);
                            onStatus(`${tr.restore}: ${s.id}`);
                            onRefresh();
                          }}
                        >
                          {tr.restore}
                        </button>
                      </div>
                    ))}
                  </>
                )}
              </div>
            )}
          </>
        )}

        {/* TAB 2: VISUAL NETWORK DOCTOR (ZERO JSON DUMPS) */}
        {rightTab === "doctor" && activeLabId && topology && (
          <div>
            <div className="kv-row">
              <label>{tr.sourceNode}</label>
              <select className="inp mono" value={diagSrc} onChange={(e) => onSetDiagSrc(e.target.value)}>
                {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
              </select>
            </div>
            <div className="kv-row">
              <label>{tr.destination}</label>
              <select className="inp mono" value={diagDst} onChange={(e) => onSetDiagDst(e.target.value)}>
                {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
              </select>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6, marginBottom: 8 }}>
              <select className="inp" value={diagProto} onChange={(e) => setDiagProto(e.target.value)}>
                <option value="icmp">ICMP</option>
                <option value="http">HTTP</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="dns">DNS</option>
              </select>
              <input className="inp mono" placeholder={tr.dstPortOpt} value={diagPort} onChange={(e) => setDiagPort(e.target.value)} />
            </div>
            <button
              className="btn primary"
              style={{ width: "100%", justifyContent: "center", marginBottom: 10 }}
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  const res = await api.diagnose(activeLabId, {
                    source_node: diagSrc,
                    destination: diagDst,
                    protocol: diagProto,
                    dst_port: diagPort ? Number(diagPort) : undefined,
                  });
                  setDoctorRes(res);
                  onRefresh();
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? tr.analyzing : tr.runDoctor}
            </button>

            {doctorRes ? (
              <>
                {doctorRes.connectivity && (
                  <>
                    <div className={`finding-card ${doctorRes.connectivity.reachable ? "ok" : "definite"}`}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                        <span className={`pill ${doctorRes.connectivity.reachable ? "ok" : "err"}`}>
                          {doctorRes.connectivity.reachable ? tr.reachable : tr.unreachable}
                        </span>
                        <span className="mono" style={{ fontSize: 10.5, color: "var(--text-dim)" }}>
                          {tr.altPaths}: {doctorRes.connectivity.alternate_paths.length}
                        </span>
                      </div>
                      <div style={{ fontSize: 12, lineHeight: 1.45 }}>{doctorRes.connectivity.answer_summary}</div>
                      {doctorRes.connectivity.throughput_bottleneck && (
                        <div className="mono" style={{ fontSize: 10.5, color: "var(--accent)", marginTop: 5 }}>
                          {tr.bottleneck}: {doctorRes.connectivity.throughput_bottleneck}
                        </div>
                      )}
                    </div>

                    <div className="sec-hdr"><span>{tr.forwardPathTrace} ({doctorRes.connectivity.forward_trace.hops.length} {tr.hopsUnit})</span></div>
                    <div className="hop-stepper">
                      {doctorRes.connectivity.forward_trace.hops.map((h) => (
                        <div key={h.step} className={`hop-row mono ${h.action.startsWith("dropped") ? "drop" : ""}`}>
                          <span style={{ color: "var(--text-faint)" }}>#{h.step}</span>
                          <div>
                            <div style={{ fontWeight: 600 }}>{h.node_id}:{h.interface}</div>
                            <div style={{ fontSize: 10, color: "var(--text-dim)" }}>{h.detail}</div>
                          </div>
                          <span style={{ fontSize: 10.5 }}>{(h.hop_latency_us / 1000).toFixed(1)}ms</span>
                        </div>
                      ))}
                    </div>
                  </>
                )}

                <div className="sec-hdr">
                  <span>{tr.diagnosticFindings}</span>
                  <span className="mono">
                    {doctorRes.audit.definite_issues} {tr.definiteShort} · {doctorRes.audit.probable_issues} {tr.probableShort}
                  </span>
                </div>
                {[...(doctorRes.connectivity?.findings ?? []), ...doctorRes.audit.findings].length === 0 ? (
                  <div className="finding-card ok">{tr.noIssuesFound}</div>
                ) : (
                  [...(doctorRes.connectivity?.findings ?? []), ...doctorRes.audit.findings].map((f, idx) => (
                    <div key={idx} className={`finding-card ${f.certainty === "definite" ? "definite" : ""}`}>
                      <div style={{ display: "flex", gap: 5, alignItems: "center", marginBottom: 4, flexWrap: "wrap" }}>
                        <span className={`pill ${f.certainty === "definite" ? "err" : "warn"}`}>
                          {f.certainty === "definite" ? tr.definiteShort : tr.probableShort}
                        </span>
                        <span className="pill mono">{f.kind}</span>
                        {f.blocking_rule_id && <span className="pill err mono">rule:{f.blocking_rule_id}</span>}
                      </div>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>{f.summary}</div>
                      <div style={{ fontSize: 11, color: "var(--ok)" }}>{tr.fixLabel}: {f.remediation}</div>
                    </div>
                  ))
                )}
                {(doctorRes.plugin_findings?.length ?? 0) > 0 && (
                  <>
                    <div className="sec-hdr">
                      <span>{tr.pluginDiagnostics} ({doctorRes.plugin_findings?.length})</span>
                    </div>
                    {doctorRes.plugin_findings?.map((pf, idx) => (
                      <div key={idx} className="finding-card">
                        <div style={{ display: "flex", gap: 5, marginBottom: 3 }}>
                          <span className="pill accent mono">{pf.plugin_id}</span>
                          <span className="pill warn">{pf.severity}</span>
                        </div>
                        <div style={{ fontSize: 11.5 }}>{pf.message}</div>
                      </div>
                    ))}
                  </>
                )}
              </>
            ) : (
              <div className="empty-box">
                {tr.emptyDoctor}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: VISUAL BENCHMARK + SVG PERCENTILE DISTRIBUTION CHART */}
        {rightTab === "bench" && activeLabId && topology && (
          <div>
            <div className="kv-row">
              <label>{tr.source}</label>
              <select className="inp mono" value={diagSrc} onChange={(e) => onSetDiagSrc(e.target.value)}>
                {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
              </select>
            </div>
            <div className="kv-row">
              <label>{tr.target}</label>
              <select className="inp mono" value={diagDst} onChange={(e) => onSetDiagDst(e.target.value)}>
                {topology.nodes.map((n) => <option key={n.id} value={n.id}>{n.id}</option>)}
              </select>
            </div>
            <div className="kv-row">
              <label>{tr.iterations}</label>
              <input className="inp mono" type="number" min={5} max={200} value={benchIters} onChange={(e) => setBenchIters(Number(e.target.value))} />
            </div>
            <button
              className="btn primary"
              style={{ width: "100%", justifyContent: "center", marginBottom: 10 }}
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  const res = await api.benchmark(activeLabId, {
                    source_node: diagSrc,
                    target: diagDst,
                    iterations: benchIters,
                    payload_bytes: 1200,
                  });
                  setBenchHistory((prev) => [res, ...prev.slice(0, 5)]);
                  const hist = await api.listBenchmarks(activeLabId).catch(() => null);
                  if (hist) setBenchComparison(hist.latest_comparison);
                  onRefresh();
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? tr.benchmarking : `${tr.executeBenchmark} (${benchIters} ${tr.probesUnit})`}
            </button>

            {latestBench ? (
              <>
                <div className="kpi-grid">
                  <div className="kpi-cell">
                    <div className="kpi-label">{tr.tcpThroughput}</div>
                    <div className="kpi-value mono" style={{ color: "var(--accent)" }}>
                      {latestBench.tcp_throughput_mbps.toFixed(1)} <span style={{ fontSize: 10 }}>Mbps</span>
                    </div>
                  </div>
                  <div className="kpi-cell">
                    <div className="kpi-label">{tr.udpThroughput}</div>
                    <div className="kpi-value mono" style={{ color: "var(--ok)" }}>
                      {latestBench.udp_throughput_mbps.toFixed(1)} <span style={{ fontSize: 10 }}>Mbps</span>
                    </div>
                  </div>
                  <div className="kpi-cell">
                    <div className="kpi-label">{tr.packetLoss}</div>
                    <div className="kpi-value mono" style={{ color: latestBench.packet_loss_percent > 0 ? "var(--err)" : "var(--ok)" }}>
                      {latestBench.packet_loss_percent.toFixed(2)}%
                    </div>
                  </div>
                  <div className="kpi-cell">
                    <div className="kpi-label">{tr.jitterMean}</div>
                    <div className="kpi-value mono">{latestBench.jitter_ms.mean.toFixed(2)} ms</div>
                  </div>
                </div>

                {/* CALIBRATED SVG LATENCY PERCENTILE CHART */}
                <div className="sec-hdr"><span>{tr.rttDistribution}</span></div>
                <svg width="100%" height="122" viewBox="0 0 330 122" style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 4 }}>
                  {(() => {
                    const stats = [
                      { k: "MIN", v: latestBench.rtt_ms.min, c: "#10b981" },
                      { k: "P50", v: latestBench.rtt_ms.p50, c: "#22d3ee" },
                      { k: "MEAN", v: latestBench.rtt_ms.mean, c: "#38bdf8" },
                      { k: "P95", v: latestBench.rtt_ms.p95, c: "#f59e0b" },
                      { k: "P99", v: latestBench.rtt_ms.p99, c: "#f97316" },
                      { k: "MAX", v: latestBench.rtt_ms.max, c: "#ef4444" },
                    ];
                    const scaleMax = Math.max(latestBench.rtt_ms.max * 1.15, 1);
                    return stats.map((st, idx) => {
                      const y = 10 + idx * 18;
                      const barW = Math.max(2, (st.v / scaleMax) * 205);
                      return (
                        <g key={st.k} transform={`translate(0, ${y})`}>
                          <text x="8" y="10" fontSize="9.5" fill="var(--text-dim)" className="mono">{st.k}</text>
                          <rect x="46" y="1" width={barW} height="11" rx="2" fill={st.c} opacity="0.88" />
                          <text x={52 + barW} y="10" fontSize="9.5" fill="var(--text)" className="mono">
                            {st.v.toFixed(2)}
                          </text>
                        </g>
                      );
                    });
                  })()}
                </svg>

                {latestBench.bottleneck_link && (
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-dim)", marginTop: 6 }}>
                    {tr.bottleneckLink}: <strong style={{ color: "var(--text)" }}>{latestBench.bottleneck_link}</strong>
                  </div>
                )}

                {benchComparison && (
                  <div className="finding-card" style={{ marginTop: 8 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                      <span style={{ fontSize: 11, fontWeight: 700 }}>{tr.vsPreviousRun}</span>
                      <span className={`pill ${benchComparison.regression_detected ? "err" : "ok"}`}>
                        {benchComparison.regression_detected ? tr.regression : tr.stable}
                      </span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-dim)", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
                      <span>RTT Δ: {benchComparison.rtt_mean_delta_ms >= 0 ? "+" : ""}{benchComparison.rtt_mean_delta_ms.toFixed(2)}ms</span>
                      <span>P95 Δ: {benchComparison.rtt_p95_delta_ms >= 0 ? "+" : ""}{benchComparison.rtt_p95_delta_ms.toFixed(2)}ms</span>
                      <span>TCP Δ: {benchComparison.tcp_throughput_delta_mbps >= 0 ? "+" : ""}{benchComparison.tcp_throughput_delta_mbps.toFixed(1)}Mbps</span>
                      <span>Loss Δ: {benchComparison.packet_loss_delta_percent >= 0 ? "+" : ""}{benchComparison.packet_loss_delta_percent.toFixed(2)}%</span>
                    </div>
                  </div>
                )}
              </>
            ) : (
              <div className="empty-box">{tr.emptyBenchmark}</div>
            )}
          </div>
        )}

        {/* TAB 4: VISUAL CHAOS ENGINEERING RUNNER */}
        {rightTab === "chaos" && activeLabId && (
          <div>
            <div className="sec-hdr"><span>{tr.chaosScenarioLabel}</span></div>
            <textarea
              className="inp mono"
              style={{ width: "100%", height: 155, fontSize: 11, resize: "vertical" }}
              value={chaosYaml}
              onChange={(e) => setChaosYaml(e.target.value)}
            />
            <button
              className="btn warn"
              style={{ width: "100%", justifyContent: "center", margin: "7px 0 10px" }}
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  const res = await api.chaos(activeLabId, chaosYaml);
                  setChaosRes(res);
                  onStatus(`${res.scenario_name}: ${res.availability_percent.toFixed(1)}%`);
                  onRefresh();
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? tr.runningChaos : tr.runChaos}
            </button>

            {chaosRes ? (
              <>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <strong className="mono">{chaosRes.scenario_name}</strong>
                  <span className={`pill ${chaosRes.passed ? "ok" : "err"}`}>
                    {chaosRes.passed ? tr.assertionsPassed : tr.assertionFailed}
                  </span>
                </div>

                {/* Availability Bar */}
                <div style={{ marginBottom: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, marginBottom: 3 }}>
                    <span>{tr.availability}</span>
                    <span className="mono">{chaosRes.availability_percent.toFixed(2)}%</span>
                  </div>
                  <div style={{ height: 8, background: "var(--bg-surface)", borderRadius: 3, overflow: "hidden", border: "1px solid var(--border)" }}>
                    <div
                      style={{
                        width: `${Math.min(100, chaosRes.availability_percent)}%`,
                        height: "100%",
                        background: chaosRes.availability_percent >= 90 ? "var(--ok)" : chaosRes.availability_percent >= 70 ? "var(--warn)" : "var(--err)",
                      }}
                    />
                  </div>
                </div>

                <div className="kpi-grid">
                  <div className="kpi-cell">
                    <div className="kpi-label">{tr.downtimeRecovery}</div>
                    <div className="kpi-value mono" style={{ fontSize: 12.5 }}>
                      {chaosRes.downtime_secs.toFixed(1)}s / {chaosRes.recovery_time_secs.toFixed(1)}s
                    </div>
                  </div>
                  <div className="kpi-cell">
                    <div className="kpi-label">{tr.peakRttProbes}</div>
                    <div className="kpi-value mono" style={{ fontSize: 12.5 }}>
                      {chaosRes.peak_rtt_ms.toFixed(1)}ms · {chaosRes.successful_requests}/{chaosRes.successful_requests + chaosRes.failed_requests}
                    </div>
                  </div>
                </div>

                {/* Visual Probe Timeline */}
                <div className="sec-hdr"><span>{tr.probeTimeline}</span></div>
                <div style={{ display: "flex", gap: 3, alignItems: "flex-end", height: 42, padding: "4px 6px", background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 4 }}>
                  {chaosRes.timeline
                    .filter((t) => t.kind === "probe")
                    .map((p, idx) => {
                      const h = p.probe_ok
                        ? Math.max(8, Math.min(32, ((p.probe_rtt_ms ?? 10) / Math.max(chaosRes.peak_rtt_ms, 10)) * 32))
                        : 32;
                      return (
                        <div
                          key={idx}
                          title={`t=${p.at_secs}s ${p.probe_ok ? `${p.probe_rtt_ms?.toFixed(1)}ms` : "OUTAGE"}`}
                          style={{
                            flex: 1,
                            height: h,
                            background: p.probe_ok ? "var(--ok)" : "var(--err)",
                            borderRadius: 2,
                          }}
                        />
                      );
                    })}
                </div>

                {chaosRes.failed_assertions.length > 0 && (
                  <div className="finding-card definite" style={{ marginTop: 8 }}>
                    {chaosRes.failed_assertions.map((a, i) => (
                      <div key={i} className="mono" style={{ fontSize: 11 }}>✗ {a}</div>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div className="empty-box">{tr.emptyChaos}</div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
};
