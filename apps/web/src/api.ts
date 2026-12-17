/**
 * Strongly-typed live REST + WebSocket API client for Nero Wire (`/api/v1`).
 * Zero mock data — all telemetry, traces, packets, diagnostics, and charts
 * reflect real backend Rust engine state.
 */

export interface CanvasPos {
  x: number;
  y: number;
}

export interface InterfaceSpec {
  name: string;
  address?: string | null;
  ipv6_address?: string | null;
  mac?: string | null;
  mtu: number;
  vlan_id?: number | null;
  enabled: boolean;
}

export interface RouteEntrySpec {
  destination: string;
  gateway?: string | null;
  interface?: string | null;
  metric: number;
}

export interface FirewallRuleSpec {
  id: string;
  chain: string;
  action: string;
  protocol: string;
  src_cidr?: string | null;
  dst_cidr?: string | null;
  dst_port?: number | { start: number; end: number } | null;
  priority: number;
  stateful?: boolean;
  description?: string;
  enabled: boolean;
}

export interface NodeSpec {
  id: string;
  name: string;
  type: string;
  interfaces: InterfaceSpec[];
  routes: RouteEntrySpec[];
  firewall_rules: FirewallRuleSpec[];
  services: Array<Record<string, unknown>>;
  position?: CanvasPos | null;
  enabled: boolean;
}

export interface LinkSpec {
  id: string;
  source: string;
  target: string;
  bandwidth: string;
  latency: string;
  jitter: string;
  packet_loss: string;
  packet_corruption: string;
  mtu: number;
  queue_size: number;
  up: boolean;
}

export interface TopologySpec {
  version: string;
  project: { name: string; description: string };
  runtime: { mode: string; seed: number; time_scale: number };
  nodes: NodeSpec[];
  links: LinkSpec[];
  routes: Array<{ node: string; destination: string; gateway?: string; metric: number }>;
}

export interface LabInfo {
  id: string;
  name: string;
  description: string;
  mode: string;
  state: string;
  seed: number;
  node_count: number;
  link_count: number;
}

export interface LinkMetric {
  link_id: string;
  up: boolean;
  bandwidth_bps: number;
  configured_latency_ms: number;
  configured_jitter_ms: number;
  configured_loss_percent: number;
  packets_transmitted: number;
  bytes_transmitted: number;
  packets_dropped_loss: number;
  packets_dropped_queue: number;
  packets_dropped_mtu: number;
  packets_corrupted: number;
  packets_duplicated: number;
  last_observed_latency_us: number;
  utilization_percent: number;
}

export interface NodeMetric {
  node_id: string;
  enabled: boolean;
  packets_tx: number;
  packets_rx: number;
  packets_forwarded: number;
  packets_dropped: number;
  estimated_cpu_percent: number;
  estimated_memory_mb: number;
}

export interface SimMetrics {
  clock: { now_us: number; running: boolean; paused: boolean; time_scale: number; events_processed: number };
  total_packets_sent: number;
  total_packets_delivered: number;
  total_packets_dropped: number;
  captured_packets: number;
  conntrack_entries: number;
  blocked_stp_ports: string[];
  links: LinkMetric[];
  nodes: NodeMetric[];
}

export interface ParsedPacket {
  id: number;
  timestamp_us: number;
  node_id: string;
  interface: string;
  direction: string;
  size: number;
  protocol: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  summary: string;
  encrypted: boolean;
  layers: Array<{ name: string; fields: Array<{ name: string; value: string }> }>;
  raw: string;
}

export interface CaptureStats {
  total_captured: number;
  buffered_count: number;
  buffered_bytes: number;
  dropped_backpressure: number;
  protocol_distribution: Record<string, number>;
  dns_transactions?: Array<{
    transaction_id: number;
    qname: string;
    latency_us?: number | null;
    answer_count: number;
    rcode?: number | null;
  }>;
  tcp_streams?: Array<{
    flow_id: string;
    packet_count: number;
    bytes: number;
    saw_syn: boolean;
    saw_syn_ack: boolean;
    saw_fin: boolean;
    saw_rst: boolean;
  }>;
  plugin_annotations?: Array<{ packet_id: number; plugin_id: string; note: string }>;
}

export interface TraceHop {
  step: number;
  node_id: string;
  interface: string;
  link_id?: string | null;
  timestamp_us: number;
  hop_latency_us: number;
  action: string;
  detail: string;
}

export interface PacketTraceResult {
  trace_id: number;
  source_node: string;
  source_ip?: string | null;
  destination_node?: string | null;
  destination_ip?: string | null;
  delivered: boolean;
  total_latency_us: number;
  hops: TraceHop[];
  drop_reason?: string | null;
  drop_node?: string | null;
  drop_detail?: string | null;
  blocking_firewall_rule?: string | null;
}

export interface DiagnosticFinding {
  kind: string;
  certainty: "definite" | "probable";
  summary: string;
  evidence: string[];
  affected_nodes: string[];
  affected_links: string[];
  blocking_rule_id?: string | null;
  remediation: string;
}

export interface DiagnoseResponse {
  audit: {
    healthy: boolean;
    definite_issues: number;
    probable_issues: number;
    findings: DiagnosticFinding[];
  };
  connectivity?: {
    source_node: string;
    destination: string;
    protocol: string;
    reachable: boolean;
    asymmetric_path: boolean;
    throughput_bottleneck?: string | null;
    answer_summary: string;
    forward_trace: PacketTraceResult;
    alternate_paths: Array<{ nodes: string[]; links: string[]; total_latency_us: number }>;
    findings: DiagnosticFinding[];
  } | null;
  plugin_findings?: Array<{ plugin_id: string; severity: string; message: string }>;
}

export interface BenchmarkComparison {
  baseline_measured_at: string;
  candidate_measured_at: string;
  rtt_mean_delta_ms: number;
  rtt_p95_delta_ms: number;
  tcp_throughput_delta_mbps: number;
  udp_throughput_delta_mbps: number;
  packet_loss_delta_percent: number;
  regression_detected: boolean;
}

export interface PluginInfo {
  manifest: {
    id: string;
    name: string;
    version: string;
    description: string;
    runtime: string;
    capabilities: string[];
    permissions: string[];
  };
  state: "registered" | "enabled" | "disabled";
}

export interface StatsSummary {
  count: number;
  min: number;
  max: number;
  mean: number;
  median: number;
  std_dev: number;
  p50: number;
  p95: number;
  p99: number;
}

export interface BenchmarkReport {
  source_node: string;
  target: string;
  tcp_throughput_mbps: number;
  udp_throughput_mbps: number;
  rtt_ms: StatsSummary;
  jitter_ms: StatsSummary;
  packet_loss_percent: number;
  connection_establishment_ms: StatsSummary;
  dns_resolution_ms?: StatsSummary | null;
  http_response_ms?: StatsSummary | null;
  http_rps?: number | null;
  avg_cpu_percent: number;
  avg_memory_mb: number;
  bottleneck_link?: string | null;
  environment: { iterations: number; payload_bytes: number; measured_at: string };
}

export interface ChaosReport {
  scenario_name: string;
  duration_secs: number;
  emergency_stopped: boolean;
  recovery_time_secs: number;
  downtime_secs: number;
  availability_percent: number;
  successful_requests: number;
  failed_requests: number;
  baseline_rtt_ms: number;
  peak_rtt_ms: number;
  performance_degradation_percent: number;
  failed_assertions: string[];
  passed: boolean;
  timeline: Array<{
    at_secs: number;
    kind: string;
    detail: string;
    probe_ok?: boolean | null;
    probe_rtt_ms?: number | null;
  }>;
}

export interface TemplateSummary {
  name: string;
  project_name: string;
  description: string;
  nodes: number;
  links: number;
}

export interface SimEventEntry {
  seq: number;
  timestamp_us: number;
  category: string;
  node_id?: string | null;
  link_id?: string | null;
  message: string;
}

export interface McpSessionInfo {
  session_id: string;
  client_name: string;
  client_version: string;
  protocol_version: string;
  connected_at: string;
  last_seen_at: string;
  tool_calls: number;
  last_tool?: string | null;
}

export interface McpActivityEntry {
  id: string;
  timestamp: string;
  session_id: string;
  client_name: string;
  method: string;
  tool_name?: string | null;
  lab_id?: string | null;
  ok: boolean;
  duration_ms: number;
  summary: string;
}

export interface McpStatusResponse {
  endpoint: string;
  versioned_endpoint: string;
  bind_addr: string;
  auth_required: boolean;
  protocol_versions: string[];
  tool_count: number;
  active_sessions: McpSessionInfo[];
  recent_activity: McpActivityEntry[];
}

const API = "/api/v1";

export function getSavedApiToken(): string {
  try {
    return window.localStorage.getItem("nerowire_api_token") ?? "";
  } catch {
    return "";
  }
}

export function saveApiToken(token: string) {
  try {
    if (token.trim()) {
      window.localStorage.setItem("nerowire_api_token", token.trim());
    } else {
      window.localStorage.removeItem("nerowire_api_token");
    }
  } catch {
    // ignore storage restriction
  }
}

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const hdrs: Record<string, string> = { ...(extra ?? {}) };
  const tok = getSavedApiToken();
  if (tok) hdrs["Authorization"] = `Bearer ${tok}`;
  return hdrs;
}

export function wsUrl(path: string): string {
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const tok = getSavedApiToken();
  const sep = path.includes("?") ? "&" : "?";
  const suffix = tok ? `${sep}token=${encodeURIComponent(tok)}` : "";
  return `${proto}://${window.location.host}${path}${suffix}`;
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const hdrs = authHeaders(body !== undefined ? { "Content-Type": "application/json" } : undefined);
  const resp = await fetch(`${API}${path}`, {
    method,
    headers: Object.keys(hdrs).length > 0 ? hdrs : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!resp.ok) {
    const txt = await resp.text();
    try {
      const parsed = JSON.parse(txt);
      throw new Error(parsed?.error?.message ?? txt);
    } catch {
      throw new Error(txt || `HTTP ${resp.status}`);
    }
  }
  return (await resp.json()) as T;
}

async function reqText(path: string): Promise<string> {
  const hdrs = authHeaders();
  const resp = await fetch(`${API}${path}`, {
    headers: Object.keys(hdrs).length > 0 ? hdrs : undefined,
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.text();
}

export const api = {
  health: () => req<Record<string, unknown>>("GET", "/health"),
  mcpStatus: () => req<McpStatusResponse>("GET", "/mcp/status"),
  probeMcp: async (tokenOverride?: string): Promise<{
    ok: boolean;
    protocolVersion: string;
    sessionId: string | null;
    toolCount: number;
    rttMs: number;
    error?: string;
  }> => {
    const t0 = performance.now();
    const hdrs: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": "2025-03-26",
    };
    const tok = (tokenOverride ?? getSavedApiToken()).trim();
    if (tok) hdrs["Authorization"] = `Bearer ${tok}`;
    try {
      const initResp = await fetch("/mcp", {
        method: "POST",
        headers: hdrs,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "nerowire-ui-probe", version: "0.2.0" },
          },
        }),
      });
      if (!initResp.ok) {
        return {
          ok: false,
          protocolVersion: "",
          sessionId: null,
          toolCount: 0,
          rttMs: Math.round(performance.now() - t0),
          error: `HTTP ${initResp.status}`,
        };
      }
      const sid = initResp.headers.get("mcp-session-id");
      const initJson = await initResp.json();
      const pv = initJson?.result?.protocolVersion ?? "unknown";
      const listHdrs = sid ? { ...hdrs, "Mcp-Session-Id": sid } : hdrs;
      const listResp = await fetch("/mcp", {
        method: "POST",
        headers: listHdrs,
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      });
      const listJson = await listResp.json();
      const toolCount = Array.isArray(listJson?.result?.tools) ? listJson.result.tools.length : 0;
      if (sid) {
        await fetch("/mcp", { method: "DELETE", headers: listHdrs }).catch(() => {});
      }
      return {
        ok: true,
        protocolVersion: pv,
        sessionId: sid,
        toolCount,
        rttMs: Math.round(performance.now() - t0),
      };
    } catch (e) {
      return {
        ok: false,
        protocolVersion: "",
        sessionId: null,
        toolCount: 0,
        rttMs: Math.round(performance.now() - t0),
        error: String(e),
      };
    }
  },
  templates: () => req<{ templates: TemplateSummary[] }>("GET", "/templates"),
  launchTemplate: (name: string) => req<LabInfo>("POST", `/templates/${encodeURIComponent(name)}/launch`, {}),
  listLabs: () => req<{ labs: LabInfo[] }>("GET", "/labs"),
  createLab: (payload: Record<string, unknown>) => req<LabInfo>("POST", "/labs", payload),
  getLab: (id: string) =>
    req<{
      info: LabInfo;
      topology: TopologySpec;
      validation: { valid: boolean; errors: Array<{ code: string; message: string }>; warnings: Array<{ code: string; message: string }> };
      metrics: SimMetrics;
    }>("GET", `/labs/${encodeURIComponent(id)}`),
  getTopologyYaml: (id: string) => reqText(`/labs/${encodeURIComponent(id)}/topology?format=yaml`),
  applyTopologyYaml: (id: string, yaml: string) =>
    req("POST", `/labs/${encodeURIComponent(id)}/topology/yaml`, { yaml }),
  putTopology: (id: string, topology: TopologySpec) =>
    req("PUT", `/labs/${encodeURIComponent(id)}/topology`, topology),
  deleteLab: (id: string) => req("DELETE", `/labs/${encodeURIComponent(id)}`),
  startLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/start`, {}),
  stopLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/stop`, {}),
  pauseLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/pause`, {}),
  resumeLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/resume`, {}),
  stepLab: (id: string) => req("POST", `/labs/${encodeURIComponent(id)}/step`, {}),
  setSpeed: (id: string, time_scale: number) =>
    req("POST", `/labs/${encodeURIComponent(id)}/speed`, { time_scale }),
  addNode: (id: string, payload: Record<string, unknown>) =>
    req<NodeSpec>("POST", `/labs/${encodeURIComponent(id)}/nodes`, payload),
  patchNode: (id: string, nodeId: string, payload: Record<string, unknown>) =>
    req<NodeSpec>("PATCH", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}`, payload),
  deleteNode: (id: string, nodeId: string) =>
    req("DELETE", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}`),
  addRoute: (id: string, nodeId: string, payload: Record<string, unknown>) =>
    req("POST", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/routes`, payload),
  deleteRoute: (id: string, nodeId: string, idx: number) =>
    req("DELETE", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/routes/${idx}`),
  addFirewallRule: (id: string, nodeId: string, payload: Record<string, unknown>) =>
    req("POST", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/firewall`, payload),
  deleteFirewallRule: (id: string, nodeId: string, ruleId: string) =>
    req("DELETE", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/firewall/${encodeURIComponent(ruleId)}`),
  execNode: (id: string, nodeId: string, command: string) =>
    req<{ exit_code: number; stdout: string; stderr: string; mode: string }>(
      "POST",
      `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/exec`,
      { command }
    ),
  addLink: (id: string, payload: Record<string, unknown>) =>
    req<LinkSpec>("POST", `/labs/${encodeURIComponent(id)}/links`, payload),
  patchLink: (id: string, linkId: string, payload: Record<string, unknown>) =>
    req<LinkSpec>("PATCH", `/labs/${encodeURIComponent(id)}/links/${encodeURIComponent(linkId)}`, payload),
  deleteLink: (id: string, linkId: string) =>
    req("DELETE", `/labs/${encodeURIComponent(id)}/links/${encodeURIComponent(linkId)}`),
  tracePacket: (id: string, payload: Record<string, unknown>) =>
    req<PacketTraceResult>("POST", `/labs/${encodeURIComponent(id)}/trace`, payload),
  queryPackets: (id: string, filter: string) =>
    req<{ total_matched: number; packets: ParsedPacket[] }>(
      "GET",
      `/labs/${encodeURIComponent(id)}/packets?limit=250&filter=${encodeURIComponent(filter)}`
    ),
  packetStats: (id: string) => req<CaptureStats>("GET", `/labs/${encodeURIComponent(id)}/packets/stats`),
  importPackets: async (id: string, file: File): Promise<{ imported: number; format: string }> => {
    const buf = await file.arrayBuffer();
    const hdrs = authHeaders({ "Content-Type": "application/octet-stream" });
    const resp = await fetch(`${API}/labs/${encodeURIComponent(id)}/packets/import`, {
      method: "POST",
      headers: hdrs,
      body: buf,
    });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json();
  },
  listPlugins: () => req<{ plugins: PluginInfo[] }>("GET", "/plugins"),
  togglePlugin: (pluginId: string, enabled: boolean) =>
    req("POST", `/plugins/${encodeURIComponent(pluginId)}/toggle`, { enabled }),
  listBenchmarks: (id: string) =>
    req<{ runs: BenchmarkReport[]; latest_comparison: BenchmarkComparison | null }>(
      "GET",
      `/labs/${encodeURIComponent(id)}/benchmarks`
    ),
  startCapture: (id: string) => req("POST", `/labs/${encodeURIComponent(id)}/capture/start`, { nodes: [] }),
  stopCapture: (id: string) => req("POST", `/labs/${encodeURIComponent(id)}/capture/stop`, {}),
  diagnose: (id: string, payload: Record<string, unknown>) =>
    req<DiagnoseResponse>("POST", `/labs/${encodeURIComponent(id)}/diagnose`, payload),
  benchmark: (id: string, payload: Record<string, unknown>) =>
    req<BenchmarkReport>("POST", `/labs/${encodeURIComponent(id)}/benchmark`, payload),
  chaos: (id: string, yaml: string) => req<ChaosReport>("POST", `/labs/${encodeURIComponent(id)}/chaos`, { yaml }),
  events: (id: string) => req<{ events: SimEventEntry[] }>("GET", `/labs/${encodeURIComponent(id)}/events?limit=150`),
  createSnapshot: (id: string, label: string) =>
    req<{ id: string; label: string }>("POST", `/labs/${encodeURIComponent(id)}/snapshots`, { label, kind: "simulation_runtime" }),
  listSnapshots: (id: string) =>
    req<{ snapshots: Array<{ id: string; label: string; virtual_clock_us: number }> }>("GET", `/labs/${encodeURIComponent(id)}/snapshots`),
  restoreSnapshot: (id: string, snapId: string) =>
    req("POST", `/labs/${encodeURIComponent(id)}/snapshots/${encodeURIComponent(snapId)}/restore`, {}),
  reportUrl: (id: string, format: string) => `${API}/labs/${encodeURIComponent(id)}/report?format=${format}`,
  exportPacketsUrl: (id: string, format: string) => `${API}/labs/${encodeURIComponent(id)}/packets/export?format=${format}`,
  downloadFile: async (path: string, fallbackFilename: string): Promise<void> => {
    const hdrs = authHeaders();
    const url = path.startsWith(API) || path.startsWith("http") ? path : `${API}${path}`;
    const resp = await fetch(url, {
      headers: Object.keys(hdrs).length > 0 ? hdrs : undefined,
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => "");
      throw new Error(txt || `HTTP ${resp.status}`);
    }
    const cd = resp.headers.get("content-disposition") ?? "";
    const match = cd.match(/filename="?([^"]+)"?/i);
    const filename = match?.[1] ?? fallbackFilename;
    const blob = await resp.blob();
    const objUrl = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
    }
  },
};

export function formatHexDump(hexStr: string): string {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hexStr.length; i += 2) {
    bytes.push(parseInt(hexStr.slice(i, i + 2), 16));
  }
  const lines: string[] = [];
  for (let row = 0; row < bytes.length; row += 16) {
    const slice = bytes.slice(row, row + 16);
    const offset = row.toString(16).padStart(4, "0");
    const hexPart = slice
      .map((b, i) => b.toString(16).padStart(2, "0") + (i === 7 ? " " : ""))
      .join(" ")
      .padEnd(48, " ");
    const asciiPart = slice.map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${offset}  ${hexPart}  ${asciiPart}`);
  }
  return lines.join("\n");
}
