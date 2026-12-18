"""Shared fixtures for mocked boto3 clients."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from src.aws.mock_clients import build_mock_clients
from src.aws.mock_data import MOCK_ACCOUNT_ID, PUBLIC_ACCESS_BLOCK_LOCKED


def client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


@pytest.fixture
def mock_clients():
    return build_mock_clients()


@pytest.fixture
def locked_pab() -> dict[str, bool]:
    return dict(PUBLIC_ACCESS_BLOCK_LOCKED)


def make_s3_client(
    *,
    buckets: list[str],
    public_access_blocks: dict[str, dict[str, bool] | None] | None = None,
    acls: dict[str, dict[str, Any]] | None = None,
    policy_status: dict[str, dict[str, Any] | None] | None = None,
    locations: dict[str, str | None] | None = None,
) -> MagicMock:
    public_access_blocks = public_access_blocks or {}
    acls = acls or {}
    policy_status = policy_status or {}
    locations = locations or {}

    client = MagicMock()
    client.list_buckets.return_value = {
        "Buckets": [{"Name": name} for name in buckets],
        "Owner": {"ID": "owner"},
    }

    def get_location(Bucket: str) -> dict[str, Any]:
        return {"LocationConstraint": locations.get(Bucket)}

    def get_pab(Bucket: str) -> dict[str, Any]:
        config = public_access_blocks.get(Bucket, PUBLIC_ACCESS_BLOCK_LOCKED)
        if config is None:
            raise client_error("NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": config}

    def get_acl(Bucket: str) -> dict[str, Any]:
        return acls.get(
            Bucket,
            {
                "Owner": {"ID": "owner"},
                "Grants": [
                    {
                        "Grantee": {"Type": "CanonicalUser", "ID": "owner"},
                        "Permission": "FULL_CONTROL",
                    }
                ],
            },
        )

    def get_policy_status(Bucket: str) -> dict[str, Any]:
        status = policy_status.get(Bucket, {"IsPublic": False})
        if status is None:
            raise client_error("NoSuchBucketPolicy", "GetBucketPolicyStatus")
        return {"PolicyStatus": status}

    client.get_bucket_location.side_effect = get_location
    client.get_public_access_block.side_effect = get_pab
    client.get_bucket_acl.side_effect = get_acl
    client.get_bucket_policy_status.side_effect = get_policy_status
    return client


def make_s3control_client(config: dict[str, bool] | None = None, missing: bool = False) -> MagicMock:
    client = MagicMock()
    if missing:
        client.get_public_access_block.side_effect = client_error(
            "NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock"
        )
    else:
        client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": config or dict(PUBLIC_ACCESS_BLOCK_LOCKED)
        }
    return client


def make_ec2_client(groups: list[dict[str, Any]]) -> MagicMock:
    client = MagicMock()
    client.describe_security_groups.return_value = {"SecurityGroups": groups}
    paginator = MagicMock()
    paginator.paginate.return_value = [{"SecurityGroups": groups}]
    client.get_paginator.return_value = paginator
    return client


def private_acl() -> dict[str, Any]:
    return {
        "Owner": {"ID": "owner"},
        "Grants": [
            {"Grantee": {"Type": "CanonicalUser", "ID": "owner"}, "Permission": "FULL_CONTROL"}
        ],
    }


def public_acl(uri: str, permission: str = "READ") -> dict[str, Any]:
    acl = private_acl()
    acl["Grants"].append({"Grantee": {"Type": "Group", "URI": uri}, "Permission": permission})
    return acl


@pytest.fixture
def account_id() -> str:
    return MOCK_ACCOUNT_ID
