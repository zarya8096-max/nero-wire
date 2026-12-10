/**
 * Live REST + WebSocket API client for Nero Wire backend (`/api/v1`).
 * Never produces mock data — every state update reflects actual engine state.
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

export interface NodeSpec {
  id: string;
  name: string;
  type: string;
  interfaces: InterfaceSpec[];
  routes: Array<{ destination: string; gateway?: string; interface?: string; metric: number }>;
  firewall_rules: Array<{
    id: string;
    chain: string;
    action: string;
    protocol: string;
    src_cidr?: string | null;
    dst_cidr?: string | null;
    dst_port?: number | null;
    priority: number;
    enabled: boolean;
  }>;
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
  configured_loss_percent: number;
  packets_transmitted: number;
  packets_dropped_loss: number;
  packets_dropped_queue: number;
  packets_dropped_mtu: number;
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
  destination_node?: string | null;
  delivered: boolean;
  total_latency_us: number;
  hops: TraceHop[];
  drop_reason?: string | null;
  drop_node?: string | null;
  drop_detail?: string | null;
  blocking_firewall_rule?: string | null;
}

export interface TemplateSummary {
  name: string;
  project_name: string;
  description: string;
  nodes: number;
  links: number;
}

const API = "/api/v1";

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const resp = await fetch(`${API}${path}`, {
    method,
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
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

export const api = {
  health: () => req<Record<string, unknown>>("GET", "/health"),
  templates: () => req<{ templates: TemplateSummary[] }>("GET", "/templates"),
  launchTemplate: (name: string) => req<LabInfo>("POST", `/templates/${encodeURIComponent(name)}/launch`, {}),
  listLabs: () => req<{ labs: LabInfo[] }>("GET", "/labs"),
  createLab: (payload: Record<string, unknown>) => req<LabInfo>("POST", "/labs", payload),
  getLab: (id: string) =>
    req<{ info: LabInfo; topology: TopologySpec; validation: { valid: boolean; errors: Array<{ code: string; message: string }>; warnings: Array<{ code: string; message: string }> }; metrics: SimMetrics }>(
      "GET",
      `/labs/${encodeURIComponent(id)}`
    ),
  deleteLab: (id: string) => req("DELETE", `/labs/${encodeURIComponent(id)}`),
  startLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/start`, {}),
  stopLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/stop`, {}),
  pauseLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/pause`, {}),
  resumeLab: (id: string) => req<LabInfo>("POST", `/labs/${encodeURIComponent(id)}/resume`, {}),
  stepLab: (id: string) => req("POST", `/labs/${encodeURIComponent(id)}/step`, {}),
  setSpeed: (id: string, time_scale: number) => req("POST", `/labs/${encodeURIComponent(id)}/speed`, { time_scale }),
  putTopology: (id: string, topology: TopologySpec) => req("PUT", `/labs/${encodeURIComponent(id)}/topology`, topology),
  addNode: (id: string, payload: Record<string, unknown>) => req<NodeSpec>("POST", `/labs/${encodeURIComponent(id)}/nodes`, payload),
  patchNode: (id: string, nodeId: string, payload: Record<string, unknown>) =>
    req<NodeSpec>("PATCH", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}`, payload),
  deleteNode: (id: string, nodeId: string) => req("DELETE", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}`),
  addRoute: (id: string, nodeId: string, payload: Record<string, unknown>) =>
    req("POST", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/routes`, payload),
  addFirewallRule: (id: string, nodeId: string, payload: Record<string, unknown>) =>
    req("POST", `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/firewall`, payload),
  execNode: (id: string, nodeId: string, command: string) =>
    req<{ exit_code: number; stdout: string; stderr: string; mode: string }>(
      "POST",
      `/labs/${encodeURIComponent(id)}/nodes/${encodeURIComponent(nodeId)}/exec`,
      { command }
    ),
  addLink: (id: string, payload: Record<string, unknown>) => req<LinkSpec>("POST", `/labs/${encodeURIComponent(id)}/links`, payload),
  patchLink: (id: string, linkId: string, payload: Record<string, unknown>) =>
    req<LinkSpec>("PATCH", `/labs/${encodeURIComponent(id)}/links/${encodeURIComponent(linkId)}`, payload),
  deleteLink: (id: string, linkId: string) => req("DELETE", `/labs/${encodeURIComponent(id)}/links/${encodeURIComponent(linkId)}`),
  tracePacket: (id: string, payload: Record<string, unknown>) =>
    req<PacketTraceResult>("POST", `/labs/${encodeURIComponent(id)}/trace`, payload),
  queryPackets: (id: string, filter: string) =>
    req<{ total_matched: number; packets: ParsedPacket[] }>(
      "GET",
      `/labs/${encodeURIComponent(id)}/packets?limit=200&filter=${encodeURIComponent(filter)}`
    ),
  startCapture: (id: string) => req("POST", `/labs/${encodeURIComponent(id)}/capture/start`, { nodes: [] }),
  stopCapture: (id: string) => req("POST", `/labs/${encodeURIComponent(id)}/capture/stop`, {}),
  diagnose: (id: string, payload: Record<string, unknown>) =>
    req<Record<string, unknown>>("POST", `/labs/${encodeURIComponent(id)}/diagnose`, payload),
  benchmark: (id: string, payload: Record<string, unknown>) =>
    req<Record<string, unknown>>("POST", `/labs/${encodeURIComponent(id)}/benchmark`, payload),
  chaos: (id: string, yaml: string) => req<Record<string, unknown>>("POST", `/labs/${encodeURIComponent(id)}/chaos`, { yaml }),
  events: (id: string) => req<{ events: Array<{ seq: number; timestamp_us: number; category: string; node_id?: string; link_id?: string; message: string }> }>("GET", `/labs/${encodeURIComponent(id)}/events?limit=100`),
  createSnapshot: (id: string, label: string) =>
    req<{ id: string; label: string }>("POST", `/labs/${encodeURIComponent(id)}/snapshots`, { label, kind: "simulation_runtime" }),
  listSnapshots: (id: string) => req<{ snapshots: Array<{ id: string; label: string; virtual_clock_us: number }> }>("GET", `/labs/${encodeURIComponent(id)}/snapshots`),
  restoreSnapshot: (id: string, snapId: string) =>
    req("POST", `/labs/${encodeURIComponent(id)}/snapshots/${encodeURIComponent(snapId)}/restore`, {}),
  reportUrl: (id: string, format: string) => `${API}/labs/${encodeURIComponent(id)}/report?format=${format}`,
  exportPacketsUrl: (id: string, format: string) => `${API}/labs/${encodeURIComponent(id)}/packets/export?format=${format}`,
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
    const hexPart = slice.map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const asciiPart = slice.map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${offset}  ${hexPart}  ${asciiPart}`);
  }
  return lines.join("\n");
}
