"""Tests for mock AWS clients used by demo mode."""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from src.aws.mock_clients import build_mock_clients
from src.aws.mock_data import MOCK_ACCOUNT_ID


def test_mock_sts_identity():
    clients = build_mock_clients()
    identity = clients.sts.get_caller_identity()
    assert identity["Account"] == MOCK_ACCOUNT_ID
    assert clients.mock is True


def test_mock_s3_missing_public_access_block():
    clients = build_mock_clients()
    with pytest.raises(ClientError) as exc:
        clients.s3.get_public_access_block(Bucket="acme-backup-unconfigured")
    assert exc.value.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration"


def test_mock_s3_missing_policy():
    clients = build_mock_clients()
    with pytest.raises(ClientError) as exc:
        clients.s3.get_bucket_policy_status(Bucket="acme-backup-unconfigured")
    assert exc.value.response["Error"]["Code"] == "NoSuchBucketPolicy"


def test_mock_ec2_paginator_lists_groups():
    clients = build_mock_clients()
    pages = list(clients.ec2.get_paginator("describe_security_groups").paginate())
    assert len(pages[0]["SecurityGroups"]) == 8
