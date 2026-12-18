"""Command-line interface for scans, reports, and the local dashboard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.html_report import write_html_report
from src.scanner import run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src",
        description=(
            "Defensive, read-only AWS checks for public S3 exposure and "
            "overly permissive EC2 security group ingress."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Run checks and print a JSON report")
    _add_scan_flags(scan)
    scan.add_argument("--output", "-o", help="Write the JSON report to this path")

    report = subparsers.add_parser("report", help="Generate JSON and/or HTML reports")
    _add_scan_flags(report)
    report.add_argument("--json", dest="json_path", help="Write the JSON report to this path")
    report.add_argument("--html", dest="html_path", help="Write a self-contained HTML report")

    dashboard = subparsers.add_parser("dashboard", help="Start the local findings dashboard")
    _add_scan_flags(dashboard)
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=8000)

    return parser


def _add_scan_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use built-in sample AWS responses. No credentials or network calls.",
    )
    parser.add_argument("--region", default="us-east-1", help="AWS region for EC2 checks")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "dashboard":
        from src.dashboard import run_dashboard

        run_dashboard(mock=args.mock, region=args.region, host=args.host, port=args.port)
        return 0

    report = run_scan(region=args.region, mock=args.mock)

    if args.command == "scan":
        payload = json.dumps(report, indent=2)
        if args.output:
            Path(args.output).write_text(payload + "\n", encoding="utf-8")
        else:
            sys.stdout.write(payload + "\n")
        _print_summary(report, stream=sys.stderr)
        return 0

    if args.command == "report":
        if not args.json_path and not args.html_path:
            parser.error("report requires --json and/or --html")
        if args.json_path:
            Path(args.json_path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.html_path:
            write_html_report(report, args.html_path)
        _print_summary(report, stream=sys.stderr)
        return 0

    parser.error(f"Unknown command: {args.command}")
    return 2


def _print_summary(report: dict, stream) -> None:
    summary = report["summary"]
    counts = summary["by_severity"]
    stream.write(
        "Scan complete "
        f"mode={report['mode']} "
        f"findings={summary['total']} "
        f"CRITICAL={counts['CRITICAL']} "
        f"HIGH={counts['HIGH']} "
        f"MEDIUM={counts['MEDIUM']} "
        f"LOW={counts['LOW']} "
        f"INFO={counts['INFO']}\n"
    )


if __name__ == "__main__":
    raise SystemExit(main())
