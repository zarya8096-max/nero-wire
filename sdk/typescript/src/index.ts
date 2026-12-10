/**
 * Official TypeScript SDK for Nero Wire REST API v1.
 * Uses standard Fetch API (Node 18+ and modern browsers) with zero runtime dependencies.
 */

export interface ClientOptions {
  baseUrl?: string;
  token?: string;
}

export interface CreateLabOptions {
  name?: string;
  mode?: "simulation" | "real";
  seed?: number;
  description?: string;
  yaml?: string;
  id?: string;
}

export interface CreateNodeOptions {
  id: string;
  nodeType: string;
  address?: string;
  interfaces?: Array<{ name: string; address?: string }>;
  services?: Array<Record<string, unknown>>;
}

export interface ConnectOptions {
  source: string | NodeRef;
  target: string | NodeRef;
  sourceInterface?: string;
  targetInterface?: string;
  linkId?: string;
  bandwidth?: string;
  latency?: string;
  jitter?: string;
  packetLoss?: string;
  mtu?: number;
}

export interface BenchmarkOptions {
  source: string | NodeRef;
  target: string | NodeRef;
  iterations?: number;
  payloadBytes?: number;
  httpPort?: number;
}

export class NeroWireApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string
  ) {
    super(`[${status} ${code}] ${message}`);
    this.name = "NeroWireApiError";
  }
}

export interface NodeRef {
  id: string;
  nodeType: string;
}

export class NeroWire {
  readonly baseUrl: string;
  readonly token?: string;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "http://127.0.0.1:7878").replace(/\/+$/, "");
    this.token = options.token;
  }

  async request<T = unknown>(
    method: string,
    path: string,
    body?: unknown,
    expectText = false
  ): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!resp.ok) {
      const text = await resp.text();
      let code = "http_error";
      let msg = text;
      try {
        const parsed = JSON.parse(text);
        code = parsed?.error?.code ?? code;
        msg = parsed?.error?.message ?? msg;
      } catch {
        // plain error text
      }
      throw new NeroWireApiError(resp.status, code, msg);
    }
    if (expectText) {
      return (await resp.text()) as unknown as T;
    }
    return (await resp.json()) as T;
  }

  health(): Promise<Record<string, unknown>> {
    return this.request("GET", "/api/v1/health");
  }

  capabilities(): Promise<Record<string, unknown>> {
    return this.request("GET", "/api/v1/capabilities");
  }

  async listLabs(): Promise<Array<Record<string, unknown>>> {
    const res = await this.request<{ labs: Array<Record<string, unknown>> }>("GET", "/api/v1/labs");
    return res.labs;
  }

  async createLab(opts: CreateLabOptions = {}): Promise<Lab> {
    const info = await this.request<Record<string, unknown>>("POST", "/api/v1/labs", {
      name: opts.name ?? "ts-lab",
      mode: opts.mode ?? "simulation",
      seed: opts.seed ?? 42,
      description: opts.description ?? "",
      yaml: opts.yaml,
      id: opts.id,
    });
    return new Lab(this, String(info.id), info);
  }
}

export class Lab {
  private autoIp = 2;
  private linkSeq = 1;

  constructor(
    readonly client: NeroWire,
    readonly id: string,
    public info: Record<string, unknown>
  ) {}

  private p(suffix = ""): string {
    return `/api/v1/labs/${encodeURIComponent(this.id)}${suffix}`;
  }

  async createNode(opts: CreateNodeOptions): Promise<NodeRef> {
    const ifaces = opts.interfaces ?? [
      {
        name: "eth0",
        address: opts.address ?? `10.101.0.${this.autoIp++}/24`,
      },
    ];
    const created = await this.client.request<Record<string, unknown>>("POST", this.p("/nodes"), {
      id: opts.id,
      name: opts.id,
      type: opts.nodeType,
      interfaces: ifaces,
      services: opts.services ?? [],
    });
    return { id: String(created.id), nodeType: String(created.type ?? opts.nodeType) };
  }

  connect(opts: ConnectOptions): Promise<Record<string, unknown>> {
    const src = typeof opts.source === "string" ? opts.source : opts.source.id;
    const dst = typeof opts.target === "string" ? opts.target : opts.target.id;
    const lid = opts.linkId ?? `link-${String(this.linkSeq++).padStart(2, "0")}`;
    return this.client.request("POST", this.p("/links"), {
      id: lid,
      source: `${src}:${opts.sourceInterface ?? "eth0"}`,
      target: `${dst}:${opts.targetInterface ?? "eth0"}`,
      bandwidth: opts.bandwidth ?? "100mbps",
      latency: opts.latency ?? "10ms",
      jitter: opts.jitter,
      packet_loss: opts.packetLoss,
      mtu: opts.mtu,
    });
  }

  setLinkConditions(linkId: string, patch: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.client.request("PATCH", this.p(`/links/${encodeURIComponent(linkId)}`), patch);
  }

  async start(): Promise<Record<string, unknown>> {
    this.info = await this.client.request("POST", this.p("/start"), {});
    return this.info;
  }

  async stop(): Promise<Record<string, unknown>> {
    this.info = await this.client.request("POST", this.p("/stop"), {});
    return this.info;
  }

  delete(): Promise<Record<string, unknown>> {
    return this.client.request("DELETE", this.p());
  }

  exec(node: string | NodeRef, command: string): Promise<Record<string, unknown>> {
    const nid = typeof node === "string" ? node : node.id;
    return this.client.request("POST", this.p(`/nodes/${encodeURIComponent(nid)}/exec`), { command });
  }

  benchmark(opts: BenchmarkOptions): Promise<Record<string, unknown>> {
    const src = typeof opts.source === "string" ? opts.source : opts.source.id;
    const dst = typeof opts.target === "string" ? opts.target : opts.target.id;
    return this.client.request("POST", this.p("/benchmark"), {
      source_node: src,
      target: dst,
      iterations: opts.iterations ?? 20,
      payload_bytes: opts.payloadBytes ?? 1200,
      http_port: opts.httpPort,
    });
  }

  diagnose(source?: string | NodeRef, destination?: string | NodeRef, protocol = "icmp"): Promise<Record<string, unknown>> {
    return this.client.request("POST", this.p("/diagnose"), {
      source_node: source ? (typeof source === "string" ? source : source.id) : undefined,
      destination: destination ? (typeof destination === "string" ? destination : destination.id) : undefined,
      protocol,
    });
  }

  queryPackets(filter = "", offset = 0, limit = 50): Promise<Record<string, unknown>> {
    const q = new URLSearchParams({ filter, offset: String(offset), limit: String(limit) });
    return this.client.request("GET", this.p(`/packets?${q.toString()}`));
  }

  metrics(): Promise<Record<string, unknown>> {
    return this.client.request("GET", this.p("/metrics"));
  }

  createSnapshot(label = "ts-snapshot", kind: "configuration" | "simulation_runtime" = "simulation_runtime"): Promise<Record<string, unknown>> {
    return this.client.request("POST", this.p("/snapshots"), { label, kind });
  }

  restoreSnapshot(snapshotId: string): Promise<Record<string, unknown>> {
    return this.client.request("POST", this.p(`/snapshots/${encodeURIComponent(snapshotId)}/restore`), {});
  }

  exportReport(format: "markdown" | "json" | "html" = "markdown"): Promise<string> {
    return this.client.request<string>("GET", this.p(`/report?format=${format}`), undefined, true);
  }
}
