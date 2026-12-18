"""AWS Lambda entry point for scheduled or on-demand read-only scans.

The function only calls describe/get/list APIs. It does not modify AWS
resources. Deploy with the accompanying SAM template; this repository does
not deploy anything on its own.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from src.scanner import run_scan

LOGGER = logging.getLogger(__name__)
LOGGER.setLevel(logging.INFO)


def handler(event: dict[str, Any] | None, context: Any) -> dict[str, Any]:
    event = event or {}
    region = str(event.get("region") or os.environ.get("AWS_REGION") or "us-east-1")
    mock = bool(event.get("mock") or os.environ.get("SCAN_MODE", "").lower() == "mock")

    LOGGER.info("Starting read-only security scan region=%s mock=%s", region, mock)
    report = run_scan(region=region, mock=mock)
    LOGGER.info(
        "Scan complete findings=%s critical=%s high=%s",
        report["summary"]["total"],
        report["summary"]["by_severity"]["CRITICAL"],
        report["summary"]["by_severity"]["HIGH"],
    )

    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(report),
        "report": report,
    }
