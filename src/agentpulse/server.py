"""Zero-dependency HTTP REST API and static dashboard server for agentpulse."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any

from .analytics import analyze_security_report, analyze_trace, build_demo_bundle, parse_trace_jsonl

STATIC_DIR = Path(__file__).resolve().parent / "static"


class PulseHandler(BaseHTTPRequestHandler):
    """Serves the agentpulse dashboard UI and JSON telemetry endpoints."""

    server_version = "agentpulse/0.1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, content: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 5_000_000:
            raise ValueError("Request body must be between 1 byte and 5 MB.")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            index_file = STATIC_DIR / "index.html"
            self._send_html(HTTPStatus.OK, index_file.read_bytes())
            return
        if self.path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "agentpulse"})
            return
        if self.path == "/api/demo":
            self._send_json(HTTPStatus.OK, build_demo_bundle())
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            data = self._read_json_body()
            if self.path == "/api/analyze-trace":
                raw_jsonl = data.get("jsonl")
                if isinstance(raw_jsonl, str):
                    events = parse_trace_jsonl(raw_jsonl)
                elif isinstance(data.get("events"), list):
                    events = data["events"]
                else:
                    raise ValueError("Expected 'jsonl' string or 'events' array.")
                self._send_json(HTTPStatus.OK, analyze_trace(events))
                return

            if self.path == "/api/analyze-scan":
                self._send_json(HTTPStatus.OK, analyze_security_report(data))
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except json.JSONDecodeError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer bound to host:port."""
    return ThreadingHTTPServer((host, port), PulseHandler)
