"""Unit tests for S3 public exposure checks."""

from __future__ import annotations

from src.models import ScanError, Severity
from src.scanners.s3_public import scan_s3_public_exposure
from tests.conftest import make_s3_client, make_s3control_client, public_acl

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"


def _scan(s3, s3control, account_id="123456789012"):
    errors: list[ScanError] = []
    findings, count = scan_s3_public_exposure(s3, s3control, account_id, errors)
    return findings, count, errors


def test_secure_bucket_produces_no_bucket_findings(account_id):
    s3 = make_s3_client(buckets=["secure-logs"])
    findings, count, errors = _scan(s3, make_s3control_client(), account_id)

    assert count == 1
    assert errors == []
    assert findings == []


def test_missing_bucket_public_access_block_is_high(account_id):
    s3 = make_s3_client(
        buckets=["unconfigured"],
        public_access_blocks={"unconfigured": None},
        policy_status={"unconfigured": None},
    )
    findings, _, errors = _scan(s3, make_s3control_client(), account_id)

    assert errors == []
    assert len(findings) == 1
    assert findings[0].check == "s3_bucket_public_access_block"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].resource_id == "unconfigured"


def test_disabled_bucket_public_access_block_is_high(account_id):
    s3 = make_s3_client(
        buckets=["open-pab"],
        public_access_blocks={
            "open-pab": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            }
        },
    )
    findings, _, _ = _scan(s3, make_s3control_client(), account_id)

    assert findings[0].severity == Severity.HIGH
    assert "BlockPublicAcls" in findings[0].evidence["disabled_settings"]


def test_public_acl_all_users_is_critical(account_id):
    s3 = make_s3_client(
        buckets=["public-acl"],
        acls={"public-acl": public_acl(ALL_USERS, "READ")},
    )
    findings, _, _ = _scan(s3, make_s3control_client(), account_id)

    public_acl_findings = [item for item in findings if item.check == "s3_bucket_public_acl"]
    assert len(public_acl_findings) == 1
    assert public_acl_findings[0].severity == Severity.CRITICAL
    assert public_acl_findings[0].evidence["public_grants"][0]["group"] == "AllUsers"


def test_authenticated_users_acl_is_critical(account_id):
    s3 = make_s3_client(
        buckets=["auth-acl"],
        acls={"auth-acl": public_acl(AUTH_USERS, "WRITE")},
    )
    findings, _, _ = _scan(s3, make_s3control_client(), account_id)

    assert any(
        item.check == "s3_bucket_public_acl" and item.severity == Severity.CRITICAL
        for item in findings
    )


def test_public_policy_status_is_critical(account_id):
    s3 = make_s3_client(
        buckets=["public-policy"],
        policy_status={"public-policy": {"IsPublic": True}},
    )
    findings, _, _ = _scan(s3, make_s3control_client(), account_id)

    policy_findings = [item for item in findings if item.check == "s3_bucket_public_policy"]
    assert len(policy_findings) == 1
    assert policy_findings[0].severity == Severity.CRITICAL


def test_missing_bucket_policy_is_not_a_finding(account_id):
    s3 = make_s3_client(
        buckets=["no-policy"],
        policy_status={"no-policy": None},
    )
    findings, _, errors = _scan(s3, make_s3control_client(), account_id)

    assert errors == []
    assert findings == []


def test_account_public_access_block_disabled_is_high(account_id):
    s3 = make_s3_client(buckets=[])
    s3control = make_s3control_client(
        {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    )
    findings, count, _ = _scan(s3, s3control, account_id)

    assert count == 0
    assert findings[0].check == "s3_account_public_access_block"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].evidence["disabled_settings"] == ["IgnorePublicAcls"]


def test_missing_account_public_access_block_is_high(account_id):
    findings, _, _ = _scan(make_s3_client(buckets=[]), make_s3control_client(missing=True), account_id)
    assert findings[0].id.startswith("s3-account-pab-missing-")


def test_access_denied_is_recorded_without_crashing(account_id):
    s3 = make_s3_client(buckets=["locked"])
    s3.get_bucket_acl.side_effect = __import__(
        "botocore.exceptions", fromlist=["ClientError"]
    ).ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "GetBucketAcl")

    findings, count, errors = _scan(s3, make_s3control_client(), account_id)

    assert count == 1
    assert findings == []
    assert len(errors) == 1
    assert errors[0].error_code == "AccessDenied"
    assert errors[0].operation == "s3:GetBucketAcl"


def test_eu_location_constraint_maps_to_eu_west_1(account_id):
    s3 = make_s3_client(
        buckets=["legacy-eu"],
        locations={"legacy-eu": "EU"},
        public_access_blocks={"legacy-eu": None},
        policy_status={"legacy-eu": None},
    )
    findings, _, _ = _scan(s3, make_s3control_client(), account_id)
    assert findings[0].region == "eu-west-1"
