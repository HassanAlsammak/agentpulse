# agentpulse

**Zero-dependency web observability dashboard and REST API for AI agent execution traces and static security scan reports.**

`agentpulse` pairs with [`agentgate`](https://github.com/HassanAlsammak/agentgate) and [`codeprism-mcp`](https://github.com/HassanAlsammak/codeprism-mcp) to give teams a single local web interface for inspecting multi-agent spans, token usage, policy guardrail blocks, and repository security findings.

---

## Quick Start

```bash
PYTHONPATH=src python -m agentpulse serve --port 8765
```

Then open `http://127.0.0.1:8765` in your browser, click **Load Demo Bundle**, or upload any `.jsonl` trace from `agentgate` or `.json` report from `codeprism-mcp`.

### CLI Analysis Commands

```bash
PYTHONPATH=src python -m agentpulse analyze trace.jsonl
PYTHONPATH=src python -m agentpulse scan-summary scan_report.json
```

---

## HTTP API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /` | Serves the interactive single-page observability dashboard |
| `GET /api/health` | Service health check |
| `GET /api/demo` | Returns sample trace + security scan telemetry |
| `POST /api/analyze-trace` | Analyzes `{ "jsonl": "..." }` or `{ "events": [...] }` |
| `POST /api/analyze-scan` | Summarizes `{ "findings": [...] }` by severity and rule ID |

---

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

---

## License

MIT — see [LICENSE](LICENSE).
