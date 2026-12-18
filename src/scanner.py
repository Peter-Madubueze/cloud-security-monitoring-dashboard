"""Orchestrate read-only S3 and EC2 security scans."""

from __future__ import annotations

from typing import Any

from src.aws.clients import AwsClients, build_clients
from src.aws_errors import error_code, error_message
from src.models import ScanError
from src.report import build_report
from src.scanners.ec2_security_groups import scan_security_groups
from src.scanners.s3_public import scan_s3_public_exposure


def resolve_identity(clients: AwsClients, errors: list[ScanError]) -> tuple[str, str | None]:
    try:
        identity = clients.sts.get_caller_identity()
        return str(identity.get("Account", "unknown")), identity.get("Arn")
    except Exception as exc:  # noqa: BLE001
        errors.append(
            ScanError(
                resource_type="aws_account",
                resource_id="unknown",
                operation="sts:GetCallerIdentity",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return "unknown", None


def run_scan(
    *,
    region: str = "us-east-1",
    mock: bool = False,
    clients: AwsClients | None = None,
) -> dict[str, Any]:
    """Run all defensive checks and return a structured report."""
    aws_clients = clients or build_clients(region=region, mock=mock)
    errors: list[ScanError] = []
    account_id, caller_arn = resolve_identity(aws_clients, errors)

    s3_findings, buckets_scanned = scan_s3_public_exposure(
        aws_clients.s3,
        aws_clients.s3control,
        account_id,
        errors,
    )
    sg_findings, groups_scanned = scan_security_groups(
        aws_clients.ec2,
        aws_clients.region,
        errors,
    )

    return build_report(
        findings=[*s3_findings, *sg_findings],
        errors=errors,
        account_id=account_id,
        region=aws_clients.region,
        mode="mock" if aws_clients.mock or mock else "live",
        buckets_scanned=buckets_scanned,
        security_groups_scanned=groups_scanned,
        caller_arn=caller_arn,
    )
