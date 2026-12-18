"""Realistic sample AWS API responses for local demo and unit tests.

These fixtures are synthetic. Account IDs, bucket names, and security group
IDs are placeholders and do not correspond to a real AWS account.
"""

from __future__ import annotations

from typing import Any

MOCK_ACCOUNT_ID = "123456789012"
MOCK_REGION = "us-east-1"
MOCK_CALLER_ARN = f"arn:aws:iam::{MOCK_ACCOUNT_ID}:user/security-auditor"

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

PUBLIC_ACCESS_BLOCK_OPEN: dict[str, bool] = {
    "BlockPublicAcls": False,
    "IgnorePublicAcls": False,
    "BlockPublicPolicy": False,
    "RestrictPublicBuckets": False,
}

PUBLIC_ACCESS_BLOCK_LOCKED: dict[str, bool] = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}

PUBLIC_ACCESS_BLOCK_PARTIAL: dict[str, bool] = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": False,
    "RestrictPublicBuckets": False,
}


def _owner() -> dict[str, str]:
    return {"DisplayName": "demo-account", "ID": "canonical-owner-id"}


def _private_acl() -> dict[str, Any]:
    return {
        "Owner": _owner(),
        "Grants": [
            {
                "Grantee": {
                    "Type": "CanonicalUser",
                    "ID": "canonical-owner-id",
                    "DisplayName": "demo-account",
                },
                "Permission": "FULL_CONTROL",
            }
        ],
    }


def _public_acl(uri: str, permission: str = "READ") -> dict[str, Any]:
    acl = _private_acl()
    acl["Grants"].append(
        {
            "Grantee": {"Type": "Group", "URI": uri},
            "Permission": permission,
        }
    )
    return acl


MOCK_CALLER_IDENTITY: dict[str, Any] = {
    "UserId": "AIDAEXAMPLESECURITYAUDIT",
    "Account": MOCK_ACCOUNT_ID,
    "Arn": MOCK_CALLER_ARN,
}

MOCK_ACCOUNT_PUBLIC_ACCESS_BLOCK: dict[str, Any] = {
    "PublicAccessBlockConfiguration": {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
}

MOCK_BUCKETS: list[dict[str, Any]] = [
    {
        "Name": "acme-prod-public-assets",
        "CreationDate": "2024-03-12T09:14:22.000Z",
        "region": "us-east-1",
        "public_access_block": PUBLIC_ACCESS_BLOCK_OPEN,
        "acl": _public_acl(ALL_USERS, "READ"),
        "policy_status": {"IsPublic": True},
    },
    {
        "Name": "acme-logs-archive",
        "CreationDate": "2023-11-02T16:40:01.000Z",
        "region": "us-east-1",
        "public_access_block": PUBLIC_ACCESS_BLOCK_LOCKED,
        "acl": _private_acl(),
        "policy_status": {"IsPublic": False},
    },
    {
        "Name": "acme-dev-website",
        "CreationDate": "2025-01-18T11:05:44.000Z",
        "region": "us-west-2",
        "public_access_block": PUBLIC_ACCESS_BLOCK_PARTIAL,
        "acl": _private_acl(),
        "policy_status": {"IsPublic": True},
    },
    {
        "Name": "acme-backup-unconfigured",
        "CreationDate": "2022-08-30T04:22:19.000Z",
        "region": "eu-west-1",
        "public_access_block": None,
        "acl": _private_acl(),
        "policy_status": None,
    },
    {
        "Name": "acme-partner-drop",
        "CreationDate": "2024-09-07T13:51:08.000Z",
        "region": "us-east-1",
        "public_access_block": PUBLIC_ACCESS_BLOCK_LOCKED,
        "acl": _public_acl(AUTHENTICATED_USERS, "WRITE"),
        "policy_status": {"IsPublic": False},
    },
]


def _ip_permission(
    protocol: str,
    from_port: int | None,
    to_port: int | None,
    ipv4: list[str] | None = None,
    ipv6: list[str] | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    permission: dict[str, Any] = {
        "IpProtocol": protocol,
        "UserIdGroupPairs": [],
        "IpRanges": [],
        "Ipv6Ranges": [],
        "PrefixListIds": [],
    }
    if from_port is not None:
        permission["FromPort"] = from_port
    if to_port is not None:
        permission["ToPort"] = to_port
    for cidr in ipv4 or []:
        entry: dict[str, str] = {"CidrIp": cidr}
        if description:
            entry["Description"] = description
        permission["IpRanges"].append(entry)
    for cidr in ipv6 or []:
        entry = {"CidrIpv6": cidr}
        if description:
            entry["Description"] = description
        permission["Ipv6Ranges"].append(entry)
    return permission


MOCK_SECURITY_GROUPS: list[dict[str, Any]] = [
    {
        "GroupId": "sg-0a1b2c3d4e5f60001",
        "GroupName": "bastion-ssh-open",
        "Description": "Bastion host with SSH exposed to the internet",
        "VpcId": "vpc-0demo111111111111",
        "IpPermissions": [
            _ip_permission("tcp", 22, 22, ipv4=["0.0.0.0/0"], description="SSH from anywhere"),
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60002",
        "GroupName": "windows-rdp-ipv6",
        "Description": "Windows jump host with RDP open on IPv6",
        "VpcId": "vpc-0demo111111111111",
        "IpPermissions": [
            _ip_permission("tcp", 3389, 3389, ipv6=["::/0"], description="RDP from anywhere IPv6"),
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60003",
        "GroupName": "mysql-public",
        "Description": "Application database accidentally opened to the world",
        "VpcId": "vpc-0demo111111111111",
        "IpPermissions": [
            _ip_permission("tcp", 3306, 3306, ipv4=["0.0.0.0/0"], description="MySQL"),
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60004",
        "GroupName": "allow-all-ingress",
        "Description": "Legacy group permitting all inbound traffic",
        "VpcId": "vpc-0demo222222222222",
        "IpPermissions": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"], description="All traffic"),
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60005",
        "GroupName": "web-tier-public",
        "Description": "Public web tier allowing HTTP and HTTPS",
        "VpcId": "vpc-0demo111111111111",
        "IpPermissions": [
            _ip_permission("tcp", 80, 80, ipv4=["0.0.0.0/0"], ipv6=["::/0"]),
            _ip_permission("tcp", 443, 443, ipv4=["0.0.0.0/0"], ipv6=["::/0"]),
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60006",
        "GroupName": "app-internal",
        "Description": "Application tier reachable only from the VPC",
        "VpcId": "vpc-0demo111111111111",
        "IpPermissions": [
            _ip_permission("tcp", 8080, 8080, ipv4=["10.0.0.0/8"]),
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "UserIdGroupPairs": [{"GroupId": "sg-0a1b2c3d4e5f60005"}],
                "IpRanges": [],
                "Ipv6Ranges": [],
                "PrefixListIds": [],
            },
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60007",
        "GroupName": "postgres-private",
        "Description": "PostgreSQL reachable only from the application security group",
        "VpcId": "vpc-0demo111111111111",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "UserIdGroupPairs": [{"GroupId": "sg-0a1b2c3d4e5f60006"}],
                "IpRanges": [],
                "Ipv6Ranges": [],
                "PrefixListIds": [],
            }
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["10.0.0.0/8"]),
        ],
    },
    {
        "GroupId": "sg-0a1b2c3d4e5f60008",
        "GroupName": "wide-admin-range",
        "Description": "Port range that includes SSH and other admin services",
        "VpcId": "vpc-0demo222222222222",
        "IpPermissions": [
            _ip_permission("tcp", 20, 25, ipv4=["0.0.0.0/0"], description="Wide admin range"),
        ],
        "IpPermissionsEgress": [
            _ip_permission("-1", None, None, ipv4=["0.0.0.0/0"]),
        ],
    },
]


def mock_list_buckets_response() -> dict[str, Any]:
    return {
        "Buckets": [
            {"Name": bucket["Name"], "CreationDate": bucket["CreationDate"]}
            for bucket in MOCK_BUCKETS
        ],
        "Owner": _owner(),
    }


def bucket_by_name(name: str) -> dict[str, Any]:
    for bucket in MOCK_BUCKETS:
        if bucket["Name"] == name:
            return bucket
    raise KeyError(name)
