"""Unit tests for agentpulse trace and security scan analytics."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentpulse.analytics import (
    analyze_security_report,
    analyze_trace,
    build_demo_bundle,
    load_trace_file,
    parse_trace_jsonl,
)


class TestAnalytics(unittest.TestCase):
    def test_parse_and_analyze_trace_and_security(self) -> None:
        bundle = build_demo_bundle()
        trace = bundle["trace"]
        self.assertEqual(trace["status"], "completed")
        self.assertEqual(trace["tokens"]["total_tokens"], 355)
        self.assertEqual(len(trace["blocked_events"]), 1)
        self.assertEqual(len(trace["agents"]), 2)

        sec = bundle["security"]
        self.assertEqual(sec["finding_count"], 1)
        self.assertEqual(sec["by_severity"]["high"], 1)

    def test_load_trace_file_and_invalid_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_file = Path(tmp) / "run.jsonl"
            trace_file.write_text(
                json.dumps(
                    {
                        "seq": 1,
                        "event_type": "run_end",
                        "agent": "worker",
                        "span_id": "s1",
                        "payload": {"status": "completed", "output": "ok"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary = load_trace_file(trace_file)
            self.assertEqual(summary["status"], "completed")
            self.assertEqual(summary["final_output"], "ok")

        with self.assertRaises(ValueError):
            parse_trace_jsonl("{not-json}\n")

        sec = analyze_security_report(
            {"findings": [{"rule_id": "SEC001", "severity": "high"}, {"rule_id": "AST003", "severity": "medium"}]}
        )
        self.assertEqual(sec["by_rule"], {"SEC001": 1, "AST003": 1})


if __name__ == "__main__":
    unittest.main()
