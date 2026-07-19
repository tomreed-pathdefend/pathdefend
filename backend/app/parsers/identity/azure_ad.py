"""
Azure AD / Entra ID — CSV portal or Graph API export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


class AzureADParser(BaseParser):
    PRODUCT_NAME = "Azure AD / Entra ID"
    PRODUCT_SLUG = "azure_ad"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "User principal name", "Display name", "User type",
        "Account enabled", "Last sign-in",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("User principal name", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing 'User principal name', skipping")
                    continue

                enabled_raw = row.get("Account enabled", "True").strip().lower()
                criticality = Severity.info if enabled_raw in ("false", "no", "0") else Severity.medium

                user_type = row.get("User type", "").strip()
                tech = [user_type] if user_type else []

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=NodeType.identity,
                    platform=Platform.cloud,
                    technology_stack=tech,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
