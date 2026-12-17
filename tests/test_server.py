"""Live HTTP integration tests for the agentpulse server and CLI."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentpulse.cli import main as cli_main
from agentpulse.server import create_server


class TestServerAndCli(unittest.TestCase):
    def test_http_endpoints_and_dashboard(self) -> None:
        httpd = create_server(host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{port}"
            with opener.open(f"{base}/") as resp:
                self.assertEqual(resp.status, 200)
                html_text = resp.read().decode("utf-8")
                self.assertIn("agentpulse Observability", html_text)

            with opener.open(f"{base}/api/health") as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")

            with opener.open(f"{base}/api/demo") as resp:
                demo = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(demo["trace"]["status"], "completed")

            req = urllib.request.Request(
                f"{base}/api/analyze-trace",
                data=json.dumps(
                    {
                        "jsonl": json.dumps(
                            {
                                "seq": 1,
                                "event_type": "policy_block",
                                "agent": "bot",
                                "span_id": "x1",
                                "payload": {"tool": "run_shell", "reason": "denied"},
                            }
                        )
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req) as resp:
                analyzed = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(analyzed["blocked_events"]), 1)

            scan_req = urllib.request.Request(
                f"{base}/api/analyze-scan",
                data=json.dumps(
                    {"findings": [{"rule_id": "AST001", "severity": "high", "file": "a.py", "message": "eval"}]}
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(scan_req) as resp:
                scan_res = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(scan_res["finding_count"], 1)

            bad_req = urllib.request.Request(
                f"{base}/api/analyze-trace",
                data=b"{bad",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(bad_req)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cli_analyze_and_scan_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_file = Path(tmp) / "t.jsonl"
            trace_file.write_text(
                json.dumps({"seq": 1, "event_type": "run_end", "agent": "a", "span_id": "1", "payload": {"status": "completed"}})
                + "\n",
                encoding="utf-8",
            )
            scan_file = Path(tmp) / "s.json"
            scan_file.write_text(json.dumps({"findings": []}), encoding="utf-8")

            self.assertEqual(cli_main(["analyze", str(trace_file)]), 0)
            self.assertEqual(cli_main(["scan-summary", str(scan_file)]), 0)


if __name__ == "__main__":
    unittest.main()
