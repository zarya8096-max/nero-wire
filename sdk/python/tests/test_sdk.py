"""End-to-end tests for the official Python SDK against a live nerowire server."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nerowire import NeroWire  # noqa: E402


class TestPythonSdkLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        binary = repo_root / "target" / "debug" / "nerowire"
        if not binary.exists():
            binary = repo_root / "target" / "release" / "nerowire"
        if not binary.exists():
            raise RuntimeError(f"nerowire binary not built at {binary}")

        cls.tmp = tempfile.TemporaryDirectory()
        cls.port = 17878
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.proc = subprocess.Popen(
            [
                str(binary),
                "--state-dir",
                cls.tmp.name,
                "server",
                "--bind",
                f"127.0.0.1:{cls.port}",
                "--templates-dir",
                str(repo_root / "templates"),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        wire = NeroWire(cls.base_url)
        for _ in range(50):
            try:
                if wire.health().get("status") == "ok":
                    break
            except Exception:
                time.sleep(0.1)
        else:
            cls.proc.terminate()
            raise RuntimeError("nerowire server failed to start for Python SDK test")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.tmp.cleanup()

    def test_full_sdk_workflow(self) -> None:
        wire = NeroWire(self.base_url)
        lab = wire.create_lab(name="network-test", mode="simulation")
        client = lab.create_node(name="client", node_type="computer")
        server = lab.create_node(name="server", node_type="server")

        lab.connect(client, server, latency="50ms", bandwidth="100mbps")
        lab.start()

        bench = lab.benchmark(source=client, target=server, iterations=10)
        self.assertGreater(bench["rtt_ms"]["mean"], 80.0)
        self.assertEqual(bench["packet_loss_percent"], 0.0)
        self.assertGreater(bench["tcp_throughput_mbps"], 10.0)

        exec_res = client.exec("ping -c 2 server")
        self.assertEqual(exec_res["exit_code"], 0)

        pkts = lab.query_packets("protocol == ICMP")
        self.assertGreater(pkts["total_matched"], 0)

        snap = lab.create_snapshot("baseline")
        lab.set_link_conditions("link-01", up=False)
        diag = lab.diagnose(source=client, target=server)
        self.assertFalse(diag["connectivity"]["reachable"])

        lab.restore_snapshot(snap["id"])
        diag_after = lab.diagnose(source=client, target=server)
        self.assertTrue(diag_after["connectivity"]["reachable"])

        report = lab.export_report("markdown")
        self.assertIn("Nero Wire Lab Report", report)

        lab.stop()
        lab.delete()


if __name__ == "__main__":
    unittest.main()
