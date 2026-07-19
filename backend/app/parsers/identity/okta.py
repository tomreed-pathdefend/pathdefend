"""
Okta — CSV user export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


_STATUS_SEVERITY: dict[str, Severity] = {
    "active":       Severity.medium,
    "staged":       Severity.low,
    "provisioned":  Severity.low,
    "recovery":     Severity.medium,
    "locked_out":   Severity.high,
    "password_expired": Severity.medium,
    "suspended":    Severity.high,
    "deprovisioned": Severity.info,
}


class OktaParser(BaseParser):
    PRODUCT_NAME = "Okta"
    PRODUCT_SLUG = "okta"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "Login", "First Name", "Last Name", "Email",
        "Status", "User type", "MFA enrolled",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("Login", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing Login, skipping")
                    continue

                status_raw = row.get("Status", "").strip().lower().replace(" ", "_")
                criticality = _STATUS_SEVERITY.get(status_raw, Severity.medium)

                tech: list[str] = []
                mfa = row.get("MFA enrolled", "").strip().lower()
                if mfa in ("true", "yes", "1"):
                    tech.append("MFA")
                elif mfa in ("false", "no", "0"):
                    tech.append("No MFA")

                user_type = row.get("User type", "").strip()
                if user_type:
                    tech.append(user_type)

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
