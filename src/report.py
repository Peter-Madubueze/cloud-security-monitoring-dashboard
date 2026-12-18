"""Build a severity-ranked findings report."""

from __future__ import annotations

from typing import Any

from src.models import Finding, ScanError, empty_severity_counts, sort_findings, utc_now_iso


def build_report(
    *,
    findings: list[Finding],
    errors: list[ScanError],
    account_id: str,
    region: str,
    mode: str,
    buckets_scanned: int,
    security_groups_scanned: int,
    caller_arn: str | None = None,
) -> dict[str, Any]:
    ranked = sort_findings(findings)
    counts = empty_severity_counts()
    by_check: dict[str, int] = {}
    for finding in ranked:
        counts[finding.severity.value] += 1
        by_check[finding.check] = by_check.get(finding.check, 0) + 1

    return {
        "generated_at": utc_now_iso(),
        "mode": mode,
        "account_id": account_id,
        "caller_arn": caller_arn,
        "region": region,
        "scope": {
            "read_only": True,
            "checks": [
                "s3_account_public_access_block",
                "s3_bucket_public_access_block",
                "s3_bucket_public_acl",
                "s3_bucket_public_policy",
                "ec2_security_group_ingress",
            ],
        },
        "resources_scanned": {
            "s3_buckets": buckets_scanned,
            "security_groups": security_groups_scanned,
        },
        "summary": {
            "total": len(ranked),
            "by_severity": counts,
            "by_check": by_check,
            "scan_errors": len(errors),
        },
        "findings": [finding.to_dict() for finding in ranked],
        "errors": [error.to_dict() for error in errors],
    }
