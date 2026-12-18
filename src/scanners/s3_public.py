"""Read-only checks for S3 bucket public exposure."""

from __future__ import annotations

from typing import Any

from src.aws_errors import error_code, error_message, is_error_code
from src.models import Finding, ScanError, Severity

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "https://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
    "https://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}

PUBLIC_ACCESS_BLOCK_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def scan_s3_public_exposure(
    s3_client: Any,
    s3control_client: Any,
    account_id: str,
    errors: list[ScanError] | None = None,
) -> tuple[list[Finding], int]:
    """Inspect account-level and bucket-level S3 public exposure.

    Returns findings and the number of buckets listed.
    """
    scan_errors = errors if errors is not None else []
    findings: list[Finding] = []

    findings.extend(_check_account_public_access_block(s3control_client, account_id, scan_errors))

    try:
        buckets = s3_client.list_buckets().get("Buckets", [])
    except Exception as exc:  # noqa: BLE001 - scan must continue and record the error
        scan_errors.append(
            ScanError(
                resource_type="aws_account",
                resource_id=account_id,
                operation="s3:ListAllMyBuckets",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return findings, 0

    for bucket in buckets:
        name = bucket["Name"]
        region = _bucket_region(s3_client, name, scan_errors)
        findings.extend(_check_bucket_public_access_block(s3_client, name, region, scan_errors))
        findings.extend(_check_bucket_acl(s3_client, name, region, scan_errors))
        findings.extend(_check_bucket_policy_status(s3_client, name, region, scan_errors))

    return findings, len(buckets)


def _bucket_region(s3_client: Any, bucket: str, errors: list[ScanError]) -> str | None:
    try:
        location = s3_client.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    except Exception as exc:  # noqa: BLE001
        errors.append(
            ScanError(
                resource_type="s3_bucket",
                resource_id=bucket,
                operation="s3:GetBucketLocation",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return None
    if location in (None, ""):
        return "us-east-1"
    if location == "EU":
        return "eu-west-1"
    return str(location)


def _check_account_public_access_block(
    s3control_client: Any,
    account_id: str,
    errors: list[ScanError],
) -> list[Finding]:
    try:
        response = s3control_client.get_public_access_block(AccountId=account_id)
        config = response.get("PublicAccessBlockConfiguration", {})
    except Exception as exc:  # noqa: BLE001
        if is_error_code(exc, "NoSuchPublicAccessBlockConfiguration"):
            return [
                Finding(
                    id=f"s3-account-pab-missing-{account_id}",
                    severity=Severity.HIGH,
                    check="s3_account_public_access_block",
                    resource_type="aws_account",
                    resource_id=account_id,
                    title="Account S3 Block Public Access is not configured",
                    description=(
                        "The account has no S3 Block Public Access configuration. "
                        "New or misconfigured buckets can become publicly reachable."
                    ),
                    recommendation=(
                        "Enable all four account-level S3 Block Public Access settings "
                        "unless a documented exception requires public buckets."
                    ),
                    evidence={"configured": False},
                )
            ]
        errors.append(
            ScanError(
                resource_type="aws_account",
                resource_id=account_id,
                operation="s3:GetAccountPublicAccessBlock",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return []

    disabled = [key for key in PUBLIC_ACCESS_BLOCK_KEYS if not config.get(key, False)]
    if not disabled:
        return []

    return [
        Finding(
            id=f"s3-account-pab-disabled-{account_id}",
            severity=Severity.HIGH,
            check="s3_account_public_access_block",
            resource_type="aws_account",
            resource_id=account_id,
            title="Account S3 Block Public Access is not fully enabled",
            description=(
                "One or more account-level S3 Block Public Access settings are disabled: "
                + ", ".join(disabled)
                + "."
            ),
            recommendation=(
                "Enable BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and "
                "RestrictPublicBuckets at the account level."
            ),
            evidence={"disabled_settings": disabled, "configuration": dict(config)},
        )
    ]


def _check_bucket_public_access_block(
    s3_client: Any,
    bucket: str,
    region: str | None,
    errors: list[ScanError],
) -> list[Finding]:
    try:
        response = s3_client.get_public_access_block(Bucket=bucket)
        config = response.get("PublicAccessBlockConfiguration", {})
    except Exception as exc:  # noqa: BLE001
        if is_error_code(exc, "NoSuchPublicAccessBlockConfiguration"):
            return [
                Finding(
                    id=f"s3-bucket-pab-missing-{bucket}",
                    severity=Severity.HIGH,
                    check="s3_bucket_public_access_block",
                    resource_type="s3_bucket",
                    resource_id=bucket,
                    title=f"Bucket {bucket} has no Block Public Access configuration",
                    description=(
                        "This bucket does not define S3 Block Public Access. Public ACLs "
                        "or a public bucket policy can expose objects."
                    ),
                    recommendation=(
                        "Enable all four Block Public Access settings on the bucket "
                        "unless public access is explicitly required and reviewed."
                    ),
                    region=region,
                    evidence={"configured": False},
                )
            ]
        errors.append(
            ScanError(
                resource_type="s3_bucket",
                resource_id=bucket,
                operation="s3:GetBucketPublicAccessBlock",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return []

    disabled = [key for key in PUBLIC_ACCESS_BLOCK_KEYS if not config.get(key, False)]
    if not disabled:
        return []

    all_disabled = len(disabled) == len(PUBLIC_ACCESS_BLOCK_KEYS)
    return [
        Finding(
            id=f"s3-bucket-pab-disabled-{bucket}",
            severity=Severity.HIGH,
            check="s3_bucket_public_access_block",
            resource_type="s3_bucket",
            resource_id=bucket,
            title=(
                f"Bucket {bucket} has Block Public Access disabled"
                if all_disabled
                else f"Bucket {bucket} has Block Public Access partially disabled"
            ),
            description=(
                "One or more bucket-level Block Public Access settings are disabled: "
                + ", ".join(disabled)
                + "."
            ),
            recommendation=(
                "Enable BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and "
                "RestrictPublicBuckets on this bucket."
            ),
            region=region,
            evidence={"disabled_settings": disabled, "configuration": dict(config)},
        )
    ]


def _check_bucket_acl(
    s3_client: Any,
    bucket: str,
    region: str | None,
    errors: list[ScanError],
) -> list[Finding]:
    try:
        acl = s3_client.get_bucket_acl(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        errors.append(
            ScanError(
                resource_type="s3_bucket",
                resource_id=bucket,
                operation="s3:GetBucketAcl",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return []

    public_grants: list[dict[str, str]] = []
    for grant in acl.get("Grants", []):
        grantee = grant.get("Grantee", {})
        uri = grantee.get("URI", "")
        group = PUBLIC_ACL_URIS.get(uri)
        if group:
            public_grants.append(
                {
                    "group": group,
                    "permission": str(grant.get("Permission", "UNKNOWN")),
                    "uri": uri,
                }
            )

    if not public_grants:
        return []

    groups = sorted({grant["group"] for grant in public_grants})
    return [
        Finding(
            id=f"s3-bucket-public-acl-{bucket}",
            severity=Severity.CRITICAL,
            check="s3_bucket_public_acl",
            resource_type="s3_bucket",
            resource_id=bucket,
            title=f"Bucket {bucket} grants public ACL access",
            description=(
                "The bucket ACL grants permissions to "
                + ", ".join(groups)
                + ". Objects may be readable or writable without AWS authentication."
            ),
            recommendation=(
                "Remove public ACL grants, enable IgnorePublicAcls and BlockPublicAcls, "
                "and use bucket policies with explicit principals instead of public ACLs."
            ),
            region=region,
            evidence={"public_grants": public_grants},
        )
    ]


def _check_bucket_policy_status(
    s3_client: Any,
    bucket: str,
    region: str | None,
    errors: list[ScanError],
) -> list[Finding]:
    try:
        response = s3_client.get_bucket_policy_status(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if is_error_code(exc, "NoSuchBucketPolicy", "NoSuchBucketPolicyStatus"):
            return []
        errors.append(
            ScanError(
                resource_type="s3_bucket",
                resource_id=bucket,
                operation="s3:GetBucketPolicyStatus",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return []

    is_public = bool(response.get("PolicyStatus", {}).get("IsPublic"))
    if not is_public:
        return []

    return [
        Finding(
            id=f"s3-bucket-public-policy-{bucket}",
            severity=Severity.CRITICAL,
            check="s3_bucket_public_policy",
            resource_type="s3_bucket",
            resource_id=bucket,
            title=f"Bucket {bucket} has a public bucket policy",
            description=(
                "S3 GetBucketPolicyStatus reports that the bucket policy allows public access."
            ),
            recommendation=(
                "Replace public principals in the bucket policy, enable BlockPublicPolicy "
                "and RestrictPublicBuckets, and confirm the bucket is not intended to be public."
            ),
            region=region,
            evidence={"policy_status": {"IsPublic": True}},
        )
    ]
