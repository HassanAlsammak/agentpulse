"""Analytics engine for agentgate JSONL traces and codeprism-mcp security scan reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def parse_trace_jsonl(raw_text: str) -> list[dict[str, Any]]:
    """Parse newline-delimited JSON trace events while skipping blank lines."""
    events: list[dict[str, Any]] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on trace line {line_no}: {exc}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"Trace line {line_no} must be a JSON object.")
        events.append(item)
    return events


def analyze_trace(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute per-agent telemetry, tool stats, policy blocks, and timeline rows."""
    by_agent: dict[str, dict[str, Any]] = {}
    tool_counts: dict[str, int] = {}
    blocked_events: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []
    total_prompt = 0
    total_completion = 0
    final_status = "unknown"
    final_output = ""

    for ev in events:
        agent = str(ev.get("agent") or "unknown")
        ev_type = str(ev.get("event_type") or "unknown")
        payload = ev.get("payload") or {}

        stats = by_agent.setdefault(
            agent,
            {"agent": agent, "llm_turns": 0, "tool_calls": 0, "policy_blocks": 0, "tokens": 0},
        )

        if ev_type == "llm_response":
            stats["llm_turns"] += 1
            usage = ((payload.get("response") or {}).get("usage") or {})
            p_tok = int(usage.get("prompt_tokens", 0))
            c_tok = int(usage.get("completion_tokens", 0))
            total_prompt += p_tok
            total_completion += c_tok
            stats["tokens"] += p_tok + c_tok
        elif ev_type == "tool_call":
            stats["tool_calls"] += 1
            call = payload.get("call") or {}
            name = str(call.get("name") or "unknown")
            tool_counts[name] = tool_counts.get(name, 0) + 1
        elif ev_type == "policy_block":
            stats["policy_blocks"] += 1
            blocked_events.append(
                {
                    "seq": ev.get("seq"),
                    "agent": agent,
                    "tool": payload.get("tool") or payload.get("stage") or "unknown",
                    "reason": payload.get("reason") or "",
                }
            )
        elif ev_type == "run_end" and not ev.get("parent_span_id"):
            final_status = str(payload.get("status") or final_status)
            if "output" in payload:
                final_output = str(payload["output"])
        elif ev_type == "run_end" and final_status == "unknown":
            final_status = str(payload.get("status") or final_status)
            if "output" in payload and not final_output:
                final_output = str(payload["output"])

        timeline.append(
            {
                "seq": ev.get("seq"),
                "timestamp": ev.get("timestamp", ""),
                "event_type": ev_type,
                "agent": agent,
                "span_id": ev.get("span_id", ""),
                "parent_span_id": ev.get("parent_span_id"),
                "summary": _summarize_event(ev_type, payload),
            }
        )

    return {
        "event_count": len(events),
        "status": final_status,
        "final_output": final_output,
        "tokens": {
            "prompt_tokens": total_prompt,
            "completion_tokens": total_completion,
            "total_tokens": total_prompt + total_completion,
        },
        "agents": list(by_agent.values()),
        "tool_counts": tool_counts,
        "blocked_events": blocked_events,
        "timeline": timeline,
    }


def _summarize_event(event_type: str, payload: dict[str, Any]) -> str:
    if event_type == "run_start":
        return f"Prompt: {str(payload.get('prompt', ''))[:80]}"
    if event_type == "llm_response":
        resp = payload.get("response") or {}
        calls = resp.get("tool_calls") or []
        if calls:
            names = ", ".join(str(c.get("name", "")) for c in calls)
            return f"Requested tools: {names}"
        return f"Response: {str(resp.get('content', ''))[:80]}"
    if event_type == "tool_call":
        call = payload.get("call") or {}
        return f"Call {call.get('name', '')}({json.dumps(call.get('arguments', {}), ensure_ascii=False)[:60]})"
    if event_type == "tool_result":
        res = payload.get("result") or {}
        return f"{res.get('name', '')} -> {res.get('duration_ms', 0)}ms"
    if event_type == "policy_block":
        return f"Blocked {payload.get('tool', payload.get('stage', ''))}: {payload.get('reason', '')}"
    if event_type == "run_end":
        return f"Status: {payload.get('status', '')}"
    return event_type


def analyze_security_report(report: dict[str, Any]) -> dict[str, Any]:
    """Summarize codeprism-mcp security scan JSON by severity and rule ID."""
    findings = report.get("findings") or []
    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}

    for item in findings:
        sev = str(item.get("severity") or "low").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        rule = str(item.get("rule_id") or "UNKNOWN")
        by_rule[rule] = by_rule.get(rule, 0) + 1

    return {
        "finding_count": len(findings),
        "by_severity": by_severity,
        "by_rule": by_rule,
        "findings": findings,
    }


def build_demo_bundle() -> dict[str, Any]:
    """Return built-in sample trace and scan telemetry for instant dashboard preview."""
    demo_events = [
        {
            "seq": 1,
            "timestamp": "2026-12-18T00:00:01+00:00",
            "event_type": "run_start",
            "agent": "supervisor",
            "span_id": "root01",
            "parent_span_id": None,
            "payload": {"prompt": "Audit payment service safely"},
        },
        {
            "seq": 2,
            "timestamp": "2026-12-18T00:00:02+00:00",
            "event_type": "llm_response",
            "agent": "supervisor",
            "span_id": "root01",
            "parent_span_id": None,
            "payload": {
                "response": {
                    "tool_calls": [{"id": "s1", "name": "delegate_to_auditor", "arguments": {"task": "Check fees"}}],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 30},
                }
            },
        },
        {
            "seq": 3,
            "timestamp": "2026-12-18T00:00:03+00:00",
            "event_type": "policy_block",
            "agent": "auditor",
            "span_id": "work01",
            "parent_span_id": "root01",
            "payload": {"tool": "run_shell", "reason": "Tool 'run_shell' is explicitly denied by policy."},
        },
        {
            "seq": 4,
            "timestamp": "2026-12-18T00:00:04+00:00",
            "event_type": "tool_call",
            "agent": "auditor",
            "span_id": "work01",
            "parent_span_id": "root01",
            "payload": {"call": {"id": "a2", "name": "read_file", "arguments": {"path": "fees.py"}}},
        },
        {
            "seq": 5,
            "timestamp": "2026-12-18T00:00:05+00:00",
            "event_type": "tool_result",
            "agent": "auditor",
            "span_id": "work01",
            "parent_span_id": "root01",
            "payload": {"result": {"name": "read_file", "duration_ms": 1.4}},
        },
        {
            "seq": 6,
            "timestamp": "2026-12-18T00:00:06+00:00",
            "event_type": "llm_response",
            "agent": "supervisor",
            "span_id": "root01",
            "parent_span_id": None,
            "payload": {
                "response": {
                    "content": "Audit passed. Unsafe shell execution was blocked and fees.py verified.",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 180, "completion_tokens": 25},
                }
            },
        },
        {
            "seq": 7,
            "timestamp": "2026-12-18T00:00:07+00:00",
            "event_type": "run_end",
            "agent": "supervisor",
            "span_id": "root01",
            "parent_span_id": None,
            "payload": {
                "status": "completed",
                "output": "Audit passed. Unsafe shell execution was blocked and fees.py verified.",
            },
        },
    ]
    demo_scan = {
        "finding_count": 1,
        "findings": [
            {
                "rule_id": "AST005",
                "severity": "high",
                "file": "scripts/legacy_runner.py",
                "line": 14,
                "message": "subprocess called with shell=True (command injection risk).",
            }
        ],
    }
    return {
        "trace": analyze_trace(demo_events),
        "security": analyze_security_report(demo_scan),
    }


def load_trace_file(path: str | Path) -> dict[str, Any]:
    """Load and analyze a JSONL trace file from disk."""
    raw = Path(path).read_text(encoding="utf-8")
    return analyze_trace(parse_trace_jsonl(raw))
