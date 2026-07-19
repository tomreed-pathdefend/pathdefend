"""
AWS Security Hub — JSON findings export parser.
"""

from __future__ import annotations
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Severity


_RESOURCE_TYPE_MAP: dict[str, NodeType] = {
    "AwsEc2Instance":    NodeType.server,
    "AwsS3Bucket":       NodeType.application,
    "AwsRdsDbInstance":  NodeType.database,
    "AwsEcsContainer":   NodeType.container,
    "AwsEksCluster":     NodeType.kubernetes,
    "AwsLambdaFunction": NodeType.application,
    "AwsCloudFrontDistribution": NodeType.application,
}


class AwsSecurityHubParser(BaseParser):
    PRODUCT_NAME = "AWS Security Hub"
    PRODUCT_SLUG = "aws_security_hub"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["json"]
    DETECT_HEADERS = ["SchemaVersion", "ProductArn", "AwsAccountId", "Severity", "Resources"]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "json":
            return 0.0
        try:
            data = json.loads(content)
            findings = data if isinstance(data, list) else data.get("Findings", [])
            if not findings:
                return 0.0
            first = findings[0]
            matched = sum(1 for k in cls.DETECT_HEADERS if k in first)
            return matched / len(cls.DETECT_HEADERS)
        except Exception:
            return 0.0

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        findings = data if isinstance(data, list) else data.get("Findings", [])

        for i, finding in enumerate(findings):
            try:
                resources = finding.get("Resources", [])
                if not resources:
                    result.errors.append(f"Finding {i}: no Resources, skipping")
                    continue

                resource = resources[0]
                raw_id = resource.get("Id", "").strip()
                if not raw_id:
                    result.errors.append(f"Finding {i}: missing Resource.Id, skipping")
                    continue

                resource_type_raw = resource.get("Type", "")
                # Strip "AwsEc2Instance" from "AWS::EC2::Instance" style or use directly
                asset_type = NodeType.server
                for key, node_type in _RESOURCE_TYPE_MAP.items():
                    if key.lower() in resource_type_raw.lower().replace("::", ""):
                        asset_type = node_type
                        break

                severity_label = (
                    finding.get("Severity", {}).get("Label", "") or
                    finding.get("Severity", {}).get("Normalized", "")
                )
                criticality = self._severity(str(severity_label))

                # FAILED compliance → bump criticality
                compliance_status = finding.get("Compliance", {}).get("Status", "")
                if compliance_status == "FAILED" and criticality == Severity.medium:
                    criticality = Severity.high

                tech: list[str] = []
                product_name = finding.get("ProductName", "").strip()
                if product_name:
                    tech.append(product_name)

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=asset_type,
                    technology_stack=tech,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Finding {i}: {exc}")
        return result
