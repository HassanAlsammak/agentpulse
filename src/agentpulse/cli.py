"""CLI entry point for agentpulse."""

from __future__ import annotations

import argparse
import json
import sys

from .analytics import analyze_security_report, load_trace_file
from .server import create_server


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for agentpulse CLI."""
    parser = argparse.ArgumentParser(
        prog="agentpulse",
        description="Web observability dashboard and JSON analyzer for AI agent traces and security scans.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the local HTTP dashboard and REST API.")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1).")
    serve_p.add_argument("--port", type=int, default=8765, help="Port number (default 8765).")

    analyze_p = sub.add_parser("analyze", help="Analyze an agentgate JSONL trace file.")
    analyze_p.add_argument("trace", help="Path to JSONL trace file.")

    scan_p = sub.add_parser("scan-summary", help="Summarize a codeprism-mcp JSON scan file.")
    scan_p.add_argument("report", help="Path to JSON scan report file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        httpd = create_server(host=args.host, port=args.port)
        actual_port = httpd.server_address[1]
        print(f"agentpulse listening on http://{args.host}:{actual_port}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            httpd.shutdown()
        return 0

    if args.command == "analyze":
        print(json.dumps(load_trace_file(args.trace), indent=2, ensure_ascii=False))
        return 0

    if args.command == "scan-summary":
        with open(args.report, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        print(json.dumps(analyze_security_report(raw), indent=2, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
