"""Unit tests for EC2 security group ingress checks."""

from __future__ import annotations

from src.models import ScanError, Severity
from src.scanners.ec2_security_groups import scan_security_groups
from tests.conftest import make_ec2_client


def _group(group_id: str, name: str, permissions: list[dict]) -> dict:
    return {
        "GroupId": group_id,
        "GroupName": name,
        "IpPermissions": permissions,
    }


def _tcp(from_port: int, to_port: int, ipv4: str | None = None, ipv6: str | None = None) -> dict:
    permission = {
        "IpProtocol": "tcp",
        "FromPort": from_port,
        "ToPort": to_port,
        "IpRanges": [{"CidrIp": ipv4}] if ipv4 else [],
        "Ipv6Ranges": [{"CidrIpv6": ipv6}] if ipv6 else [],
        "UserIdGroupPairs": [],
    }
    return permission


def test_private_security_group_has_no_findings():
    groups = [
        _group(
            "sg-private",
            "app-internal",
            [
                _tcp(8080, 8080, ipv4="10.0.0.0/8"),
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [],
                    "Ipv6Ranges": [],
                    "UserIdGroupPairs": [{"GroupId": "sg-app"}],
                },
            ],
        )
    ]
    findings, count = scan_security_groups(make_ec2_client(groups), "us-east-1")
    assert count == 1
    assert findings == []


def test_ssh_open_to_world_is_critical():
    groups = [_group("sg-ssh", "bastion", [_tcp(22, 22, ipv4="0.0.0.0/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")

    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].evidence["sensitive_ports"][0]["port"] == 22
    assert "0.0.0.0/0" in findings[0].evidence["world_cidrs"]


def test_rdp_open_to_ipv6_world_is_critical():
    groups = [_group("sg-rdp", "windows", [_tcp(3389, 3389, ipv6="::/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "eu-west-1")

    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].region == "eu-west-1"
    assert "::/0" in findings[0].evidence["world_cidrs"]


def test_database_port_open_to_world_is_critical():
    groups = [_group("sg-db", "mysql", [_tcp(3306, 3306, ipv4="0.0.0.0/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].evidence["sensitive_ports"][0]["service"] == "MySQL/MariaDB"


def test_all_traffic_rule_is_critical():
    groups = [
        _group(
            "sg-all",
            "allow-all",
            [
                {
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    "Ipv6Ranges": [],
                    "UserIdGroupPairs": [],
                }
            ],
        )
    ]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].id.endswith("all-traffic")


def test_all_tcp_ports_are_critical():
    groups = [_group("sg-wide", "all-tcp", [_tcp(0, 65535, ipv4="0.0.0.0/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].id.endswith("all-ports")


def test_port_range_covering_ssh_is_critical():
    groups = [_group("sg-range", "admin-range", [_tcp(20, 25, ipv4="0.0.0.0/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")
    ports = {item["port"] for item in findings[0].evidence["sensitive_ports"]}
    assert 22 in ports
    assert 23 in ports
    assert findings[0].severity == Severity.CRITICAL


def test_http_open_to_world_is_medium():
    groups = [_group("sg-web", "web", [_tcp(443, 443, ipv4="0.0.0.0/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")
    assert findings[0].severity == Severity.MEDIUM


def test_vnc_open_to_world_is_high():
    groups = [_group("sg-vnc", "vnc", [_tcp(5900, 5900, ipv4="0.0.0.0/0")])]
    findings, _ = scan_security_groups(make_ec2_client(groups), "us-east-1")
    assert findings[0].severity == Severity.HIGH


def test_describe_failure_is_recorded():
    client = make_ec2_client([])
    client.get_paginator.side_effect = RuntimeError("paginator unavailable")
    client.describe_security_groups.side_effect = RuntimeError("boom")
    errors: list[ScanError] = []

    findings, count = scan_security_groups(client, "us-east-1", errors)

    assert findings == []
    assert count == 0
    assert errors[0].operation == "ec2:DescribeSecurityGroups"
