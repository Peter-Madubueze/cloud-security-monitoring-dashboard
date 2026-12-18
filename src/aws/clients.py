"""boto3 client factory with a mock-mode switch."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class SupportsS3(Protocol):
    def list_buckets(self) -> dict[str, Any]: ...

    def get_public_access_block(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_bucket_acl(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_bucket_policy_status(self, **kwargs: Any) -> dict[str, Any]: ...


class SupportsS3Control(Protocol):
    def get_public_access_block(self, **kwargs: Any) -> dict[str, Any]: ...


class SupportsEc2(Protocol):
    def describe_security_groups(self, **kwargs: Any) -> dict[str, Any]: ...


class SupportsSts(Protocol):
    def get_caller_identity(self) -> dict[str, Any]: ...


@dataclass
class AwsClients:
    """Read-only AWS clients used by the scanners."""

    s3: Any
    s3control: Any
    ec2: Any
    sts: Any
    region: str
    mock: bool = False


def build_clients(region: str = "us-east-1", mock: bool = False) -> AwsClients:
    """Return live boto3 clients or in-memory mock clients.

    Mock mode never contacts AWS and does not require credentials.
    """
    if mock:
        from src.aws.mock_clients import build_mock_clients

        return build_mock_clients(region=region)

    import boto3

    session = boto3.session.Session(region_name=region)
    return AwsClients(
        s3=session.client("s3"),
        s3control=session.client("s3control"),
        ec2=session.client("ec2"),
        sts=session.client("sts"),
        region=region,
        mock=False,
    )
