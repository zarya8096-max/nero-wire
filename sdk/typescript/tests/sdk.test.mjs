import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { NeroWire } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function findBinary() {
  const dbg = path.join(repoRoot, "target/debug/nerowire");
  if (existsSync(dbg)) return dbg;
  const rel = path.join(repoRoot, "target/release/nerowire");
  if (existsSync(rel)) return rel;
  throw new Error("nerowire binary not built");
}

test("TypeScript SDK end-to-end against live nerowire server", async () => {
  const stateDir = mkdtempSync(path.join(tmpdir(), "nw-ts-sdk-"));
  const port = 17879;
  const proc = spawn(findBinary(), ["--state-dir", stateDir, "server", "--bind", `127.0.0.1:${port}`], {
    stdio: "ignore",
  });
  const wire = new NeroWire({ baseUrl: `http://127.0.0.1:${port}` });

  try {
    let ready = false;
    for (let i = 0; i < 50; i++) {
      try {
        const h = await wire.health();
        if (h.status === "ok") {
          ready = true;
          break;
        }
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    assert.equal(ready, true, "nerowire server became ready");

    const lab = await wire.createLab({ name: "ts-e2e", mode: "simulation" });
    const client = await lab.createNode({ id: "client", nodeType: "computer" });
    const server = await lab.createNode({ id: "server", nodeType: "server" });
    await lab.connect({ source: client, target: server, latency: "25ms", bandwidth: "100mbps" });
    await lab.start();

    const bench = await lab.benchmark({ source: client, target: server, iterations: 10 });
    assert.ok(Number(bench.rtt_ms.mean) > 40);
    assert.equal(bench.packet_loss_percent, 0);

    const diag = await lab.diagnose(client, server);
    assert.equal(diag.connectivity.reachable, true);

    const report = await lab.exportReport("markdown");
    assert.ok(report.includes("Nero Wire Lab Report"));

    await lab.stop();
    await lab.delete();
  } finally {
    proc.kill("SIGTERM");
    rmSync(stateDir, { recursive: true, force: true });
  }
});
