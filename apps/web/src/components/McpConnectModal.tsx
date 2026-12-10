import React, { useMemo, useState } from "react";
import {
  api,
  getSavedApiToken,
  McpActivityEntry,
  McpSessionInfo,
  McpStatusResponse,
  saveApiToken,
} from "../api";

type ClientKind = "antigravity" | "claude-code" | "codex" | "cursor" | "claude-desktop";
type TransportKind = "http" | "stdio-bridge";

interface Props {
  open: boolean;
  mcpStatus: McpStatusResponse | null;
  liveSessions: McpSessionInfo[];
  liveActivity: McpActivityEntry[];
  onClose: () => void;
  onRefreshStatus: () => void;
}

function buildConfig(
  client: ClientKind,
  baseUrl: string,
  token: string,
  transport: TransportKind
): { targetFile: string; snippet: string; note: string } {
  const cleanBase = baseUrl.trim().replace(/\/+$/, "").replace(/\/mcp$/, "");
  const mcpUrl = `${cleanBase}/mcp`;
  const tok = token.trim();
  const useBridge = transport === "stdio-bridge" || client === "claude-desktop";

  if (client === "antigravity") {
    if (useBridge) {
      const env = tok ? { NEROWIRE_API_TOKEN: tok } : {};
      return {
        targetFile: "~/.gemini/antigravity/mcp_config.json",
        snippet: JSON.stringify(
          { mcpServers: { "nero-wire": { command: "nerowire", args: ["mcp", "connect", cleanBase], env } } },
          null,
          2
        ),
        note: "Bridges stdio directly into this running app/server with real-time canvas sync.",
      };
    }
    const entry: Record<string, unknown> = { serverUrl: mcpUrl };
    if (tok) entry.headers = { Authorization: `Bearer ${tok}` };
    return {
      targetFile: "~/.gemini/antigravity/mcp_config.json",
      snippet: JSON.stringify({ mcpServers: { "nero-wire": entry } }, null, 2),
      note: "Direct Streamable HTTP connection to this app or remote Linux server — zero local binary needed on the agent machine.",
    };
  }

  if (client === "claude-code") {
    if (useBridge) {
      const cmd = tok
        ? `claude mcp add nero-wire -e NEROWIRE_API_TOKEN="${tok}" -- nerowire mcp connect ${cleanBase}`
        : `claude mcp add nero-wire -- nerowire mcp connect ${cleanBase}`;
      return {
        targetFile: "Terminal command (~/.claude.json)",
        snippet: cmd,
        note: "Run once in your terminal; Claude Code bridges stdio directly into this app/server.",
      };
    }
    const cmd = tok
      ? `claude mcp add --transport http nero-wire ${mcpUrl} --header "Authorization: Bearer ${tok}"`
      : `claude mcp add --transport http nero-wire ${mcpUrl}`;
    return {
      targetFile: "Terminal command (~/.claude.json)",
      snippet: cmd,
      note: "Connects Claude Code directly to this running Nero Wire app or remote Linux server over Streamable HTTP.",
    };
  }

  if (client === "codex") {
    if (useBridge) {
      const envBlock = tok ? `\n[mcp_servers.nero-wire.env]\nNEROWIRE_API_TOKEN = "${tok}"\n` : "";
      return {
        targetFile: "~/.codex/config.toml",
        snippet: `[mcp_servers.nero-wire]\ncommand = "nerowire"\nargs = ["mcp", "connect", "${cleanBase}"]\n${envBlock}`,
        note: "Bridges Codex CLI directly into this running app or remote server.",
      };
    }
    const hdr = tok ? `http_headers = { Authorization = "Bearer ${tok}" }\n` : "";
    return {
      targetFile: "~/.codex/config.toml",
      snippet: `[mcp_servers.nero-wire]\nurl = "${mcpUrl}"\n${hdr}`,
      note: "Direct Streamable HTTP connection from Codex to this Nero Wire app or remote server.",
    };
  }

  if (client === "cursor") {
    const entry: Record<string, unknown> = useBridge
      ? {
          command: "nerowire",
          args: ["mcp", "connect", cleanBase],
          env: tok ? { NEROWIRE_API_TOKEN: tok } : {},
        }
      : {
          url: mcpUrl,
          ...(tok ? { headers: { Authorization: `Bearer ${tok}` } } : {}),
        };
    return {
      targetFile: ".cursor/mcp.json",
      snippet: JSON.stringify({ mcpServers: { "nero-wire": entry } }, null, 2),
      note: "Add to your project .cursor/mcp.json or global ~/.cursor/mcp.json.",
    };
  }

  // claude-desktop
  return {
    targetFile: "claude_desktop_config.json",
    snippet: JSON.stringify(
      {
        mcpServers: {
          "nero-wire": {
            command: "nerowire",
            args: ["mcp", "connect", cleanBase],
            env: tok ? { NEROWIRE_API_TOKEN: tok } : {},
          },
        },
      },
      null,
      2
    ),
    note: "Claude Desktop speaks stdio; `nerowire mcp connect` tunnels every tool call directly into this live app or remote Linux server.",
  };
}

export const McpConnectModal: React.FC<Props> = ({
  open,
  mcpStatus,
  liveSessions,
  liveActivity,
  onClose,
  onRefreshStatus,
}) => {
  const defaultOrigin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:7878";
  const [targetMode, setTargetMode] = useState<"local" | "remote">("local");
  const [remoteUrl, setRemoteUrl] = useState("https://your-linux-server:7878");
  const [token, setToken] = useState<string>(() => getSavedApiToken());
  const [client, setClient] = useState<ClientKind>("antigravity");
  const [transport, setTransport] = useState<TransportKind>("http");
  const [copied, setCopied] = useState(false);
  const [probeResult, setProbeResult] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);

  const effectiveUrl = targetMode === "local" ? defaultOrigin : remoteUrl;

  const config = useMemo(
    () => buildConfig(client, effectiveUrl, token, transport),
    [client, effectiveUrl, token, transport]
  );

  if (!open) return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(config.snippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore
    }
  };

  const handleProbe = async () => {
    setProbing(true);
    setProbeResult(null);
    const res = await api.probeMcp(token);
    setProbing(false);
    if (res.ok) {
      setProbeResult(
        `OK · protocol=${res.protocolVersion} · ${res.toolCount} tools · session=${res.sessionId?.slice(0, 8) ?? "ok"} · ${res.rttMs}ms`
      );
      onRefreshStatus();
    } else {
      setProbeResult(`FAILED · ${res.error ?? "handshake error"} (${res.rttMs}ms)`);
    }
  };

  return (
    <div className="mcp-modal-backdrop" onClick={onClose}>
      <div className="mcp-modal" onClick={(e) => e.stopPropagation()}>
        <div className="mcp-modal-hdr">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span className={`led ${liveSessions.length > 0 ? "ok" : "warn"}`} />
            <span className="mono" style={{ fontWeight: 700, fontSize: 13 }}>
              CONNECT AI AGENT VIA MCP
            </span>
            <span className="pill ok mono">{mcpStatus?.tool_count ?? 44} TOOLS</span>
            <span className="pill mono">MCP 2025-03-26</span>
          </div>
          <button className="btn" onClick={onClose}>Close</button>
        </div>

        <div className="mcp-modal-body">
          {/* LEFT: CONNECTION CONFIGURATOR */}
          <div className="mcp-col">
            <div className="form-row">
              <label>Where is this Nero Wire app running?</label>
              <div className="btn-group">
                <button
                  style={targetMode === "local" ? { background: "var(--accent-bg)", color: "var(--accent)" } : undefined}
                  onClick={() => setTargetMode("local")}
                >
                  This App ({defaultOrigin})
                </button>
                <button
                  style={targetMode === "remote" ? { background: "var(--accent-bg)", color: "var(--accent)" } : undefined}
                  onClick={() => setTargetMode("remote")}
                >
                  Remote Linux Server
                </button>
              </div>
            </div>

            {targetMode === "remote" && (
              <div className="form-row">
                <label>Remote Server URL</label>
                <input
                  className="inp mono"
                  value={remoteUrl}
                  onChange={(e) => setRemoteUrl(e.target.value)}
                  placeholder="https://lab.example.com:7878 or http://10.0.0.5:7878"
                />
              </div>
            )}

            <div className="form-row">
              <label>
                Bearer API Token {mcpStatus?.auth_required ? "(REQUIRED BY SERVER)" : "(Optional on localhost, required on remote servers)"}
              </label>
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  className="inp mono"
                  type="password"
                  value={token}
                  onChange={(e) => {
                    setToken(e.target.value);
                    saveApiToken(e.target.value);
                  }}
                  placeholder="Paste NEROWIRE_API_TOKEN (from /etc/nerowire/server.env)"
                  style={{ flex: 1 }}
                />
                <button className="btn primary" onClick={handleProbe} disabled={probing}>
                  {probing ? "Testing..." : "Test /mcp"}
                </button>
              </div>
              {probeResult && (
                <div
                  className="mono"
                  style={{
                    fontSize: 11,
                    marginTop: 4,
                    color: probeResult.startsWith("OK") ? "var(--ok)" : "var(--err)",
                  }}
                >
                  {probeResult}
                </div>
              )}
            </div>

            <div className="form-row">
              <label>AI Coding Agent Client</label>
              <div className="btn-group">
                {(
                  [
                    ["antigravity", "Antigravity"],
                    ["claude-code", "Claude Code"],
                    ["codex", "Codex"],
                    ["cursor", "Cursor"],
                    ["claude-desktop", "Claude Desktop"],
                  ] as Array<[ClientKind, string]>
                ).map(([id, label]) => (
                  <button
                    key={id}
                    style={client === id ? { background: "var(--accent-bg)", color: "var(--accent)" } : undefined}
                    onClick={() => setClient(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {client !== "claude-desktop" && (
              <div className="form-row">
                <label>Transport Mode</label>
                <div className="btn-group">
                  <button
                    style={transport === "http" ? { background: "var(--accent-bg)", color: "var(--accent)" } : undefined}
                    onClick={() => setTransport("http")}
                  >
                    Direct Streamable HTTP (/mcp)
                  </button>
                  <button
                    style={transport === "stdio-bridge" ? { background: "var(--accent-bg)", color: "var(--accent)" } : undefined}
                    onClick={() => setTransport("stdio-bridge")}
                  >
                    Stdio Bridge (nerowire mcp connect)
                  </button>
                </div>
              </div>
            )}

            <div className="form-row">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <label className="mono">{config.targetFile}</label>
                <button className="btn primary" onClick={handleCopy}>
                  {copied ? "Copied!" : "Copy Config"}
                </button>
              </div>
              <pre className="code-pre mono">{config.snippet}</pre>
              <div style={{ fontSize: 11, color: "var(--text-dim)" }}>{config.note}</div>
            </div>

            <div className="form-row">
              <label>CLI Verify Command (run on agent machine)</label>
              <pre className="code-pre mono" style={{ padding: "6px 8px" }}>
                {token.trim()
                  ? `nerowire mcp doctor --url ${effectiveUrl.replace(/\/+$/, "")} --token "${token.trim()}"`
                  : `nerowire mcp doctor --url ${effectiveUrl.replace(/\/+$/, "")}`}
              </pre>
            </div>
          </div>

          {/* RIGHT: CONNECTED AGENTS & LIVE ACTIVITY */}
          <div className="mcp-col" style={{ borderLeft: "1px solid var(--border)", paddingLeft: 14 }}>
            <div className="sec-hdr">
              <span>Connected AI Agents ({liveSessions.length})</span>
              <button className="btn" onClick={onRefreshStatus} style={{ padding: "2px 6px", fontSize: 10 }}>
                Refresh
              </button>
            </div>

            {liveSessions.length === 0 ? (
              <div className="empty-box" style={{ marginBottom: 12 }}>
                No external MCP agent connected yet.
                <div style={{ marginTop: 6, fontSize: 11 }}>
                  Paste the config on the left into Antigravity, Claude Code, Codex, Cursor, or Claude Desktop — any lab or node the agent edits appears live on your canvas.
                </div>
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6, marginBottom: 12 }}>
                {liveSessions.map((s) => (
                  <div key={s.session_id} className="agent-row">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span className="mono" style={{ fontWeight: 700, color: "var(--ok)" }}>
                        ● {s.client_name} <span style={{ color: "var(--text-dim)", fontWeight: 400 }}>v{s.client_version}</span>
                      </span>
                      <span className="pill mono">{s.tool_calls} calls</span>
                    </div>
                    <div className="mono" style={{ fontSize: 10, color: "var(--text-dim)", marginTop: 3 }}>
                      sid={s.session_id.slice(0, 8)} · proto={s.protocol_version}
                      {s.last_tool ? ` · last=${s.last_tool}` : ""}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="sec-hdr">
              <span>Live Agent Tool Stream ({liveActivity.length})</span>
            </div>
            <div style={{ maxHeight: 280, overflowY: "auto", display: "flex", flexDirection: "column", gap: 4 }}>
              {liveActivity.length === 0 ? (
                <div className="empty-box">Tool calls executed by connected AI agents will stream here in real time.</div>
              ) : (
                liveActivity.map((a) => (
                  <div key={a.id} className="agent-row" style={{ padding: "5px 8px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                      <span className="mono" style={{ fontSize: 11, fontWeight: 600 }}>
                        <span style={{ color: a.ok ? "var(--ok)" : "var(--err)" }}>{a.ok ? "✓" : "✕"}</span>{" "}
                        {a.tool_name ?? a.method}
                      </span>
                      <span className="mono" style={{ fontSize: 10, color: "var(--text-dim)" }}>
                        {a.client_name} · {a.duration_ms}ms
                      </span>
                    </div>
                    <div className="mono" style={{ fontSize: 10, color: "var(--text-dim)", marginTop: 2 }}>
                      {a.summary}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
