"""
Active Directory — CSV export parser.
Supports both Get-ADComputer and Get-ADUser PowerShell exports.
"""

from __future__ import annotations
import csv
import io
from datetime import datetime, timezone

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


# Computers inactive >90 days get flagged
_STALE_DAYS = 90


def _parse_date(value: str) -> datetime | None:
    for fmt in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _is_stale(last_logon_str: str) -> bool:
    dt = _parse_date(last_logon_str)
    if dt is None:
        return False
    delta = datetime.now(tz=timezone.utc) - dt
    return delta.days > _STALE_DAYS


def _is_computer_export(headers: list[str]) -> bool:
    computer_cols = {"DNSHostName", "OperatingSystem", "LastLogonDate"}
    return bool(computer_cols & set(headers))


class ActiveDirectoryParser(BaseParser):
    PRODUCT_NAME = "Active Directory"
    PRODUCT_SLUG = "active_directory"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    # Covers both computer and user exports
    DETECT_HEADERS = ["Name", "Enabled", "SamAccountName", "DNSHostName", "OperatingSystem"]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "csv":
            return 0.0
        first_line = content.split("\n")[0]
        headers = [h.strip().strip('"') for h in first_line.split(",")]
        computer_cols = {"DNSHostName", "OperatingSystem", "LastLogonDate"}
        user_cols = {"SamAccountName", "DisplayName", "EmailAddress", "MemberOf"}
        c_match = len(computer_cols & set(headers)) / len(computer_cols)
        u_match = len(user_cols & set(headers)) / len(user_cols)
        return max(c_match, u_match)

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        headers = list(rows[0].keys())
        if _is_computer_export(headers):
            self._parse_computers(rows, result)
        else:
            self._parse_users(rows, result)
        return result

    def _parse_computers(self, rows: list[dict], result: ParseResult) -> None:
        for i, row in enumerate(rows):
            try:
                raw_id = (row.get("DNSHostName") or row.get("Name") or "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: no DNSHostName or Name, skipping")
                    continue

                os_raw = row.get("OperatingSystem", "").lower()
                platform = self._platform(os_raw)
                asset_type = NodeType.server if "server" in os_raw else NodeType.endpoint
                os_version = row.get("OperatingSystemVersion", row.get("OperatingSystem", "")).strip() or None

                enabled = row.get("Enabled", "True").strip().lower()
                if enabled in ("false", "0", "no"):
                    criticality = Severity.info
                elif _is_stale(row.get("LastLogonDate", "")):
                    criticality = Severity.low
                else:
                    criticality = Severity.medium

                ip_address = row.get("IPv4Address", "").strip() or None

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=asset_type,
                    platform=platform,
                    os_version=os_version,
                    criticality=criticality,
                    ip_address=ip_address,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

    def _parse_users(self, rows: list[dict], result: ParseResult) -> None:
        for i, row in enumerate(rows):
            try:
                raw_id = row.get("SamAccountName", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing SamAccountName, skipping")
                    continue

                enabled = row.get("Enabled", "True").strip().lower()
                criticality = Severity.info if enabled in ("false", "0", "no") else Severity.medium

                tech: list[str] = []
                member_of = row.get("MemberOf", "").strip()
                if member_of:
                    tech.extend(g.strip() for g in member_of.split(";") if g.strip())

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=NodeType.identity,
                    platform=Platform.unknown,
                    technology_stack=tech,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
