"""Read-only checks for overly permissive EC2 security group ingress."""

from __future__ import annotations

from typing import Any, Iterable

from src.aws_errors import error_code, error_message
from src.models import Finding, ScanError, Severity

WORLD_IPV4 = "0.0.0.0/0"
WORLD_IPV6 = "::/0"

# Ports commonly abused when exposed to the internet.
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    135: "MS RPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "Microsoft SQL Server",
    1521: "Oracle",
    3306: "MySQL/MariaDB",
    3389: "RDP",
    5432: "PostgreSQL",
    5439: "Amazon Redshift",
    5984: "CouchDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    2375: "Docker API",
    2376: "Docker API TLS",
    5900: "VNC",
    6443: "Kubernetes API",
    10250: "Kubelet",
    9042: "Cassandra",
}

CRITICAL_PORTS = {22, 3389, 1433, 1521, 3306, 5432, 5439, 5984, 6379, 9200, 11211, 27017, 9042}


def scan_security_groups(
    ec2_client: Any,
    region: str,
    errors: list[ScanError] | None = None,
) -> tuple[list[Finding], int]:
    """Inspect security group ingress rules in one region.

    Returns findings and the number of security groups listed.
    """
    scan_errors = errors if errors is not None else []
    try:
        groups = list(_iter_security_groups(ec2_client))
    except Exception as exc:  # noqa: BLE001
        scan_errors.append(
            ScanError(
                resource_type="aws_region",
                resource_id=region,
                operation="ec2:DescribeSecurityGroups",
                error_code=error_code(exc),
                message=error_message(exc),
            )
        )
        return [], 0

    findings: list[Finding] = []
    for group in groups:
        findings.extend(_evaluate_group(group, region))
    return findings, len(groups)


def _iter_security_groups(ec2_client: Any) -> Iterable[dict[str, Any]]:
    get_paginator = getattr(ec2_client, "get_paginator", None)
    if callable(get_paginator):
        try:
            paginator = get_paginator("describe_security_groups")
            for page in paginator.paginate():
                yield from page.get("SecurityGroups", [])
            return
        except Exception:
            # Fall back to a single describe call for simple mock clients.
            pass

    response = ec2_client.describe_security_groups()
    yield from response.get("SecurityGroups", [])
    next_token = response.get("NextToken")
    while next_token:
        response = ec2_client.describe_security_groups(NextToken=next_token)
        yield from response.get("SecurityGroups", [])
        next_token = response.get("NextToken")


def _evaluate_group(group: dict[str, Any], region: str) -> list[Finding]:
    findings: list[Finding] = []
    group_id = group.get("GroupId", "unknown")
    group_name = group.get("GroupName", group_id)

    for index, permission in enumerate(group.get("IpPermissions", [])):
        world_cidrs = _world_cidrs(permission)
        if not world_cidrs:
            continue

        protocol = str(permission.get("IpProtocol", ""))
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        if protocol == "-1":
            findings.append(
                _finding(
                    group_id=group_id,
                    group_name=group_name,
                    region=region,
                    index=index,
                    severity=Severity.CRITICAL,
                    title=f"Security group {group_name} allows all inbound traffic from the internet",
                    description=(
                        f"{group_id} ({group_name}) permits all protocols and ports from "
                        + ", ".join(world_cidrs)
                        + "."
                    ),
                    recommendation=(
                        "Replace the all-traffic rule with least-privilege ingress from "
                        "specific CIDR ranges or referenced security groups."
                    ),
                    evidence=_rule_evidence(permission, world_cidrs, protocol, from_port, to_port),
                    suffix="all-traffic",
                )
            )
            continue

        if _covers_all_ports(from_port, to_port, protocol):
            findings.append(
                _finding(
                    group_id=group_id,
                    group_name=group_name,
                    region=region,
                    index=index,
                    severity=Severity.CRITICAL,
                    title=f"Security group {group_name} opens all {protocol.upper()} ports to the internet",
                    description=(
                        f"{group_id} ({group_name}) allows {protocol} ports "
                        f"{from_port}-{to_port} from "
                        + ", ".join(world_cidrs)
                        + "."
                    ),
                    recommendation=(
                        "Restrict the rule to required ports and trusted source ranges."
                    ),
                    evidence=_rule_evidence(permission, world_cidrs, protocol, from_port, to_port),
                    suffix="all-ports",
                )
            )
            continue

        matched_sensitive = _matched_sensitive_ports(from_port, to_port)
        if matched_sensitive:
            highest = (
                Severity.CRITICAL
                if any(port in CRITICAL_PORTS for port, _name in matched_sensitive)
                else Severity.HIGH
            )
            labels = [f"{port} ({name})" for port, name in matched_sensitive]
            findings.append(
                _finding(
                    group_id=group_id,
                    group_name=group_name,
                    region=region,
                    index=index,
                    severity=highest,
                    title=(
                        f"Security group {group_name} exposes sensitive ports to the internet"
                    ),
                    description=(
                        f"{group_id} ({group_name}) allows inbound {protocol} traffic from "
                        + ", ".join(world_cidrs)
                        + " to "
                        + ", ".join(labels)
                        + "."
                    ),
                    recommendation=(
                        "Remove internet-wide ingress on administrative and database ports. "
                        "Allow access only from bastion hosts, VPN ranges, or referenced "
                        "security groups."
                    ),
                    evidence={
                        **_rule_evidence(permission, world_cidrs, protocol, from_port, to_port),
                        "sensitive_ports": [
                            {"port": port, "service": name} for port, name in matched_sensitive
                        ],
                    },
                    suffix="sensitive-ports",
                )
            )
            continue

        findings.append(
            _finding(
                group_id=group_id,
                group_name=group_name,
                region=region,
                index=index,
                severity=Severity.MEDIUM,
                title=f"Security group {group_name} allows internet ingress",
                description=(
                    f"{group_id} ({group_name}) allows inbound {protocol} "
                    f"{_port_label(from_port, to_port)} from "
                    + ", ".join(world_cidrs)
                    + "."
                ),
                recommendation=(
                    "Confirm the service is intended to be public. Otherwise restrict "
                    "the source to trusted CIDR ranges or security groups."
                ),
                evidence=_rule_evidence(permission, world_cidrs, protocol, from_port, to_port),
                suffix="world-open",
            )
        )

    return findings


def _world_cidrs(permission: dict[str, Any]) -> list[str]:
    cidrs: list[str] = []
    for entry in permission.get("IpRanges", []):
        if entry.get("CidrIp") == WORLD_IPV4:
            cidrs.append(WORLD_IPV4)
    for entry in permission.get("Ipv6Ranges", []):
        if entry.get("CidrIpv6") == WORLD_IPV6:
            cidrs.append(WORLD_IPV6)
    return cidrs


def _covers_all_ports(from_port: Any, to_port: Any, protocol: str) -> bool:
    if protocol not in {"tcp", "udp", "6", "17"}:
        return False
    try:
        start = int(from_port)
        end = int(to_port)
    except (TypeError, ValueError):
        return False
    return start <= 0 and end >= 65535


def _matched_sensitive_ports(from_port: Any, to_port: Any) -> list[tuple[int, str]]:
    try:
        start = int(from_port)
        end = int(to_port)
    except (TypeError, ValueError):
        return []
    if start > end:
        start, end = end, start
    return [(port, name) for port, name in SENSITIVE_PORTS.items() if start <= port <= end]


def _port_label(from_port: Any, to_port: Any) -> str:
    if from_port is None and to_port is None:
        return "ports"
    if from_port == to_port:
        return f"port {from_port}"
    return f"ports {from_port}-{to_port}"


def _rule_evidence(
    permission: dict[str, Any],
    world_cidrs: list[str],
    protocol: str,
    from_port: Any,
    to_port: Any,
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "from_port": from_port,
        "to_port": to_port,
        "world_cidrs": world_cidrs,
        "ip_ranges": permission.get("IpRanges", []),
        "ipv6_ranges": permission.get("Ipv6Ranges", []),
    }


def _finding(
    *,
    group_id: str,
    group_name: str,
    region: str,
    index: int,
    severity: Severity,
    title: str,
    description: str,
    recommendation: str,
    evidence: dict[str, Any],
    suffix: str,
) -> Finding:
    return Finding(
        id=f"ec2-sg-{group_id}-{index}-{suffix}",
        severity=severity,
        check="ec2_security_group_ingress",
        resource_type="ec2_security_group",
        resource_id=group_id,
        title=title,
        description=description,
        recommendation=recommendation,
        region=region,
        evidence={**evidence, "group_name": group_name},
    )
