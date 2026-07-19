"""
Palo Alto Networks Prisma Cloud — CSPM findings export parser.

Supports two export formats from the Prisma Cloud console:
  - JSON: Alerts → Export (default export)
  - CSV:  Alerts → Export → CSV

Each finding references a cloud resource. The parser deduplicates by
resource ID and merges criticality upward — a resource with any Critical
finding is Critical, regardless of other findings.
"""

from __future__ import annotations
import csv
import io
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


# Prisma Cloud resource type → canonical NodeType
_RESOURCE_TYPE_MAP: list[tuple[str, NodeType]] = [
    # EC2 / VM / compute
    ("ec2 instance",          NodeType.server),
    ("virtual machine",       NodeType.server),
    ("compute instance",      NodeType.server),
    ("gce instance",          NodeType.server),
    # Containers / K8s
    ("eks",                   NodeType.kubernetes),
    ("aks",                   NodeType.kubernetes),
    ("gke",                   NodeType.kubernetes),
    ("kubernetes",            NodeType.kubernetes),
    ("container",             NodeType.container),
    # Databases
    ("rds",                   NodeType.database),
    ("database",              NodeType.database),
    ("sql",                   NodeType.database),
    ("cosmos",                NodeType.database),
    ("dynamo",                NodeType.database),
    # Storage / App
    ("s3",                    NodeType.application),
    ("blob",                  NodeType.application),
    ("storage",               NodeType.application),
    ("lambda",                NodeType.application),
    ("function",              NodeType.application),
    ("app service",           NodeType.application),
    ("load balancer",         NodeType.application),
    # Identity
    ("iam",                   NodeType.identity),
    ("service account",       NodeType.identity),
    ("user",                  NodeType.identity),
    # Default
]

_SEVERITY_ORDER = [
    Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info
]

_SEVERITY_RANK: dict[Severity, int] = {s: i for i, s in enumerate(_SEVERITY_ORDER)}

_INTERNET_FACING_POLICIES = {
    "publicly accessible",
    "public access",
    "internet exposed",
    "publicly exposed",
    "open to internet",
    "open security group",
    "unrestricted",
    "0.0.0.0",
}


def _resource_type(raw: str) -> NodeType:
    low = raw.lower()
    for fragment, node_type in _RESOURCE_TYPE_MAP:
        if fragment in low:
            return node_type
    return NodeType.cloud


def _is_internet_facing_hint(policy_name: str) -> bool:
    p = policy_name.lower()
    return any(kw in p for kw in _INTERNET_FACING_POLICIES)


def _merge_severity(current: Severity, incoming: Severity) -> Severity:
    """Return the higher of two severities."""
    if _SEVERITY_RANK[incoming] < _SEVERITY_RANK[current]:
        return incoming
    return current


class PrismaCloudParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Networks Prisma Cloud"
    PRODUCT_SLUG = "prisma_cloud"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["json", "csv"]
    # JSON export fingerprint keys
    DETECT_HEADERS = ["id", "status", "severity", "resource", "policyName", "cloudType"]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt == "json":
            try:
                data = json.loads(content)
                items = data if isinstance(data, list) else data.get("items", data.get("alerts", []))
                if not items:
                    return 0.0
                first = items[0] if isinstance(items, list) else {}
                matched = sum(1 for k in cls.DETECT_HEADERS if k in first)
                return matched / len(cls.DETECT_HEADERS)
            except Exception:
                return 0.0
        if fmt == "csv":
            # CSV fingerprint
            csv_headers = ["ID", "Status", "Severity", "Policy Name", "Resource Name",
                           "Resource Type", "Resource ID", "Cloud Type"]
            first_line = content.split("\n")[0]
            matched = sum(1 for h in csv_headers if h in first_line)
            return matched / len(csv_headers)
        return 0.0

    def parse(self, content: str, fmt: str) -> ParseResult:
        if fmt == "json":
            return self._parse_json(content)
        return self._parse_csv(content)

    # -------------------------------------------------------------------------
    # JSON path
    # -------------------------------------------------------------------------

    def _parse_json(self, content: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        items = data if isinstance(data, list) else data.get("items", data.get("alerts", []))

        # Deduplicate by resource ID — merge severity upward
        resources: dict[str, dict] = {}

        for i, alert in enumerate(items):
            try:
                resource = alert.get("resource", {})
                raw_id = resource.get("id", "").strip()
                if not raw_id:
                    result.errors.append(f"Alert {i}: missing resource.id, skipping")
                    continue

                severity = self._severity(alert.get("severity", ""))
                resource_type_raw = resource.get("resourceType", resource.get("type", ""))
                policy_name = alert.get("policyName", "").strip()
                cloud_type = resource.get("cloudType", alert.get("cloudType", "")).strip().lower()

                if raw_id not in resources:
                    resources[raw_id] = {
                        "resource_type_raw": resource_type_raw,
                        "severity":          severity,
                        "is_internet_facing": False,
                        "tech":              [cloud_type] if cloud_type else [],
                        "policy_names":      [],
                    }

                r = resources[raw_id]
                r["severity"] = _merge_severity(r["severity"], severity)
                r["is_internet_facing"] = r["is_internet_facing"] or _is_internet_facing_hint(policy_name)
                if policy_name:
                    r["policy_names"].append(policy_name)

            except Exception as exc:
                result.errors.append(f"Alert {i}: {exc}")

        for raw_id, r in resources.items():
            result.assets.append(CanonicalAsset(
                raw_id=raw_id,
                asset_type=_resource_type(r["resource_type_raw"]),
                platform=Platform.cloud,
                technology_stack=r["tech"],
                is_internet_facing=r["is_internet_facing"],
                criticality=r["severity"],
            ))

        return result

    # -------------------------------------------------------------------------
    # CSV path
    # -------------------------------------------------------------------------

    def _parse_csv(self, content: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))

        resources: dict[str, dict] = {}

        for i, row in enumerate(reader):
            try:
                raw_id = row.get("Resource ID", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing Resource ID, skipping")
                    continue

                severity = self._severity(row.get("Severity", ""))
                resource_type_raw = row.get("Resource Type", "").strip()
                policy_name = row.get("Policy Name", "").strip()
                cloud_type = row.get("Cloud Type", "").strip().lower()

                if raw_id not in resources:
                    resources[raw_id] = {
                        "resource_type_raw": resource_type_raw,
                        "severity":          severity,
                        "is_internet_facing": False,
                        "tech":              [cloud_type] if cloud_type else [],
                    }

                r = resources[raw_id]
                r["severity"] = _merge_severity(r["severity"], severity)
                r["is_internet_facing"] = r["is_internet_facing"] or _is_internet_facing_hint(policy_name)

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        for raw_id, r in resources.items():
            result.assets.append(CanonicalAsset(
                raw_id=raw_id,
                asset_type=_resource_type(r["resource_type_raw"]),
                platform=Platform.cloud,
                technology_stack=r["tech"],
                is_internet_facing=r["is_internet_facing"],
                criticality=r["severity"],
            ))

        return result
