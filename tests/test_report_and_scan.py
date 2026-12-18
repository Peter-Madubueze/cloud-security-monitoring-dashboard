"""Tests for report ranking, mock scans, Lambda, and the CLI."""

from __future__ import annotations

import json
from pathlib import Path

from src.cli import main
from src.lambda_handler import handler
from src.models import Finding, ScanError, Severity
from src.report import build_report
from src.scanner import run_scan


def test_report_ranks_findings_and_counts_severity():
    findings = [
        Finding(
            id="low",
            severity=Severity.LOW,
            check="example",
            resource_type="s3_bucket",
            resource_id="b",
            title="low",
            description="low",
            recommendation="n/a",
        ),
        Finding(
            id="critical",
            severity=Severity.CRITICAL,
            check="example",
            resource_type="s3_bucket",
            resource_id="a",
            title="critical",
            description="critical",
            recommendation="n/a",
        ),
        Finding(
            id="high",
            severity=Severity.HIGH,
            check="example",
            resource_type="ec2_security_group",
            resource_id="sg",
            title="high",
            description="high",
            recommendation="n/a",
        ),
    ]
    report = build_report(
        findings=findings,
        errors=[],
        account_id="123456789012",
        region="us-east-1",
        mode="mock",
        buckets_scanned=2,
        security_groups_scanned=1,
    )

    assert [item["id"] for item in report["findings"]] == ["critical", "high", "low"]
    assert report["summary"]["total"] == 3
    assert report["summary"]["by_severity"]["CRITICAL"] == 1
    assert report["summary"]["by_severity"]["HIGH"] == 1
    assert report["summary"]["by_severity"]["LOW"] == 1
    assert report["summary"]["by_severity"]["MEDIUM"] == 0
    assert report["scope"]["read_only"] is True


def test_mock_scan_returns_expected_findings():
    report = run_scan(region="us-east-1", mock=True)

    assert report["mode"] == "mock"
    assert report["account_id"] == "123456789012"
    assert report["resources_scanned"]["s3_buckets"] == 5
    assert report["resources_scanned"]["security_groups"] == 8
    assert report["summary"]["total"] == len(report["findings"])
    assert report["summary"]["by_severity"]["CRITICAL"] >= 1
    assert report["summary"]["scan_errors"] == 0
    assert report["errors"] == []

    checks = {finding["check"] for finding in report["findings"]}
    assert "s3_bucket_public_acl" in checks
    assert "s3_bucket_public_policy" in checks
    assert "s3_bucket_public_access_block" in checks
    assert "ec2_security_group_ingress" in checks

    severities = [finding["severity"] for finding in report["findings"]]
    assert severities == sorted(
        severities, key=lambda value: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(value)
    )

    resource_ids = {finding["resource_id"] for finding in report["findings"]}
    assert "acme-logs-archive" not in resource_ids
    assert "sg-0a1b2c3d4e5f60006" not in resource_ids
    assert "sg-0a1b2c3d4e5f60007" not in resource_ids


def test_lambda_handler_mock_mode_returns_json_report():
    response = handler({"mock": True, "region": "us-east-1"}, None)
    body = json.loads(response["body"])

    assert response["statusCode"] == 200
    assert body["mode"] == "mock"
    assert body["summary"]["total"] > 0
    assert "report" in response


def test_cli_scan_mock_writes_json(tmp_path: Path, capsys):
    output = tmp_path / "report.json"
    exit_code = main(["scan", "--mock", "--output", str(output)])
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["mode"] == "mock"
    assert payload["summary"]["total"] > 0
    assert "Scan complete" in captured.err


def test_cli_report_writes_html_and_json(tmp_path: Path):
    json_path = tmp_path / "out.json"
    html_path = tmp_path / "out.html"
    exit_code = main(
        ["report", "--mock", "--json", str(json_path), "--html", str(html_path)]
    )

    assert exit_code == 0
    assert json.loads(json_path.read_text(encoding="utf-8"))["mode"] == "mock"
    html = html_path.read_text(encoding="utf-8")
    assert "AWS Security Findings Report" in html
    assert "acme-prod-public-assets" in html


def test_scan_error_count_appears_in_summary():
    report = build_report(
        findings=[],
        errors=[
            ScanError(
                resource_type="s3_bucket",
                resource_id="x",
                operation="s3:GetBucketAcl",
                error_code="AccessDenied",
                message="denied",
            )
        ],
        account_id="123456789012",
        region="us-east-1",
        mode="live",
        buckets_scanned=1,
        security_groups_scanned=0,
    )
    assert report["summary"]["scan_errors"] == 1
    assert report["summary"]["total"] == 0
