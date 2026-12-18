# AWS Defensive Security Monitor

A starter project for **read-only** AWS security checks. It inspects S3 buckets for public exposure, inspects EC2 security groups for internet-wide ingress on sensitive ports, and produces a severity-ranked findings report.

The scanners call only describe, get, and list APIs. They do not create, modify, or delete AWS resources. This repository does not deploy anything to AWS.

## What it checks

| Check | What it looks for | Typical severity |
| --- | --- | --- |
| `s3_account_public_access_block` | Account-level S3 Block Public Access missing or not fully enabled | HIGH |
| `s3_bucket_public_access_block` | Bucket Block Public Access missing or disabled | HIGH |
| `s3_bucket_public_acl` | ACL grants to `AllUsers` or `AuthenticatedUsers` | CRITICAL |
| `s3_bucket_public_policy` | `GetBucketPolicyStatus` reports `IsPublic: true` | CRITICAL |
| `ec2_security_group_ingress` | Ingress from `0.0.0.0/0` or `::/0` | CRITICAL / HIGH / MEDIUM |

Security group severity:

- **CRITICAL**: all traffic (`IpProtocol -1`), all TCP/UDP ports, or sensitive ports such as SSH (22), RDP (3389), and database ports (MySQL 3306, PostgreSQL 5432, SQL Server 1433, MongoDB 27017, Redis 6379, and similar)
- **HIGH**: other administrative ports such as Telnet, SMB, VNC, Docker, and the Kubernetes API
- **MEDIUM**: other internet-open ports, including HTTP/HTTPS, so reviewers can confirm whether public exposure is intended

Each finding includes a stable id, severity, resource, description, recommendation, and evidence from the AWS API response.

## Project layout

```
src/
  scanner.py              Scan orchestration
  scanners/               S3 and EC2 check implementations
  aws/                    boto3 client factory and mock clients
  report.py               Severity-ranked JSON report
  lambda_handler.py       AWS Lambda entry point
  dashboard.py            Local FastAPI dashboard
  html_report.py          Self-contained HTML report
  cli.py                  Command-line interface
template.yaml             SAM template with read-only IAM actions
tests/                    pytest suite with mocked boto3 clients
```

## Requirements

- Python 3.12+
- Dependencies in `requirements.txt`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

`requirements-dev.txt` includes runtime packages plus pytest and httpx.

## Local demo mode (no AWS credentials)

Demo mode uses built-in sample AWS responses. It does not contact AWS and does not need credentials.

Run a scan and print JSON:

```bash
python -m src scan --mock
```

Write JSON and an HTML report:

```bash
python -m src report --mock --json reports/findings.json --html reports/findings.html
```

Start the local dashboard:

```bash
python -m src dashboard --mock --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The dashboard shows summary counts by severity, a filterable findings table, and scan metadata. `GET /api/report` returns the same JSON document as the CLI.

Sample data includes a mix of public and private buckets and security groups so the report contains CRITICAL, HIGH, and MEDIUM findings. Counts in the report are computed from those findings.

## Live read-only scan

Live mode uses the default AWS credential chain (environment variables, shared config, or an IAM role). The identity needs only the read-only actions listed in `template.yaml`:

- `sts:GetCallerIdentity`
- `s3:ListAllMyBuckets`
- `s3:GetBucketLocation`
- `s3:GetBucketAcl`
- `s3:GetBucketPublicAccessBlock`
- `s3:GetBucketPolicyStatus`
- `s3:GetAccountPublicAccessBlock`
- `ec2:DescribeSecurityGroups`

```bash
python -m src scan --region us-east-1 --output reports/findings.json
python -m src dashboard --region us-east-1
```

S3 bucket checks are account-wide. Security group checks run in the selected region.

## JSON report

The report includes:

- `generated_at`, `mode` (`mock` or `live`), `account_id`, `region`
- `resources_scanned` counts from the list APIs
- `summary.total` and `summary.by_severity`
- `findings` sorted by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`)
- `errors` for individual API calls that failed, without aborting the rest of the scan

## AWS Lambda and SAM

`src/lambda_handler.py` is the Lambda handler. It accepts an optional event:

```json
{"region": "us-east-1", "mock": false}
```

`template.yaml` defines a SAM function with the read-only IAM actions above. The daily schedule event is present and **disabled**. This project does not deploy the stack.

To inspect the template locally without deploying:

```bash
sam validate --template template.yaml
```

Do not run `sam deploy` unless you intend to create resources in an AWS account you control.

## Tests

```bash
pytest
```

The suite mocks boto3 clients and sample API responses. It covers:

- S3 public access block, public ACL, and public policy status
- EC2 world-open SSH, RDP, database, all-traffic, and port-range rules
- Report ranking and severity counts
- Mock-mode scan, Lambda handler, CLI, HTML report, and dashboard endpoints

Tests do not call AWS.

## Scope

This is a defensive monitoring starter. It reports exposure; it does not remediate findings, change security groups, or alter bucket policies.
