"""In-memory AWS clients that replay sample API responses.

Used by --mock / demo mode and by unit tests. These clients never open a
network connection and never require AWS credentials.
"""

from __future__ import annotations

from typing import Any

from src.aws.clients import AwsClients
from src.aws.mock_data import (
    MOCK_ACCOUNT_ID,
    MOCK_ACCOUNT_PUBLIC_ACCESS_BLOCK,
    MOCK_CALLER_IDENTITY,
    MOCK_REGION,
    MOCK_SECURITY_GROUPS,
    bucket_by_name,
    mock_list_buckets_response,
)
from src.aws_errors import client_error


class MockPaginator:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self._pages = pages

    def paginate(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return list(self._pages)


class MockS3Client:
    def list_buckets(self) -> dict[str, Any]:
        return mock_list_buckets_response()

    def get_bucket_location(self, Bucket: str) -> dict[str, Any]:
        bucket = bucket_by_name(Bucket)
        location = bucket["region"]
        # S3 returns None for us-east-1.
        return {"LocationConstraint": None if location == "us-east-1" else location}

    def get_public_access_block(self, Bucket: str) -> dict[str, Any]:
        bucket = bucket_by_name(Bucket)
        config = bucket["public_access_block"]
        if config is None:
            raise client_error(
                "NoSuchPublicAccessBlockConfiguration",
                "The public access block configuration was not found",
                "GetPublicAccessBlock",
            )
        return {"PublicAccessBlockConfiguration": dict(config)}

    def get_bucket_acl(self, Bucket: str) -> dict[str, Any]:
        return dict(bucket_by_name(Bucket)["acl"])

    def get_bucket_policy_status(self, Bucket: str) -> dict[str, Any]:
        status = bucket_by_name(Bucket)["policy_status"]
        if status is None:
            raise client_error(
                "NoSuchBucketPolicy",
                "The bucket policy does not exist",
                "GetBucketPolicyStatus",
            )
        return {"PolicyStatus": dict(status)}


class MockS3ControlClient:
    def get_public_access_block(self, AccountId: str) -> dict[str, Any]:
        if AccountId != MOCK_ACCOUNT_ID:
            raise client_error(
                "NoSuchPublicAccessBlockConfiguration",
                "The public access block configuration was not found",
                "GetPublicAccessBlock",
            )
        return dict(MOCK_ACCOUNT_PUBLIC_ACCESS_BLOCK)


class MockEc2Client:
    def describe_security_groups(self, **_kwargs: Any) -> dict[str, Any]:
        return {"SecurityGroups": [dict(group) for group in MOCK_SECURITY_GROUPS]}

    def get_paginator(self, operation_name: str) -> MockPaginator:
        if operation_name != "describe_security_groups":
            raise ValueError(f"Unsupported paginator: {operation_name}")
        return MockPaginator([self.describe_security_groups()])


class MockStsClient:
    def get_caller_identity(self) -> dict[str, Any]:
        return dict(MOCK_CALLER_IDENTITY)


def build_mock_clients(region: str = MOCK_REGION) -> AwsClients:
    return AwsClients(
        s3=MockS3Client(),
        s3control=MockS3ControlClient(),
        ec2=MockEc2Client(),
        sts=MockStsClient(),
        region=region,
        mock=True,
    )
