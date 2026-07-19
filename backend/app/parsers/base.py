"""
Base parser interface and ParseResult container.
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from app.parsers.schema import (
    CanonicalAsset,
    CanonicalVuln,
    CanonicalAlert,
    CanonicalConnection,
    Severity,
    NodeType,
    Platform,
)


@dataclass
class ParseResult:
    assets:      list[CanonicalAsset]      = field(default_factory=list)
    vulns:       list[CanonicalVuln]       = field(default_factory=list)
    alerts:      list[CanonicalAlert]      = field(default_factory=list)
    connections: list[CanonicalConnection] = field(default_factory=list)
    errors:      list[str]                 = field(default_factory=list)


class BaseParser(ABC):
    PRODUCT_NAME: str       # e.g. "Microsoft Defender for Endpoint"
    PRODUCT_SLUG: str       # e.g. "defender_endpoint"
    DATA_TYPES:   list[str] # e.g. ["assets", "alerts"]
    FORMATS:      list[str] # e.g. ["csv", "json"]

    # Subset of expected column/key headers used for auto-detection
    DETECT_HEADERS: list[str] = []

    @abstractmethod
    def parse(self, content: str, fmt: str) -> ParseResult: ...

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        """
        Return 0.0–1.0 confidence that this parser matches the given file content.
        Default implementation checks header presence.
        """
        if not cls.DETECT_HEADERS:
            return 0.0
        first_chunk = content[:4096].lower()
        matched = sum(1 for h in cls.DETECT_HEADERS if h.lower() in first_chunk)
        return matched / len(cls.DETECT_HEADERS)

    # -------------------------------------------------------------------------
    # Shared helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _severity(value: str, mapping: dict[str, Severity] | None = None) -> Severity:
        """Map a string severity label to Severity enum."""
        if mapping:
            return mapping.get(value.strip(), Severity.medium)
        v = value.strip().lower()
        if v in ("critical",):
            return Severity.critical
        if v in ("high",):
            return Severity.high
        if v in ("medium", "moderate"):
            return Severity.medium
        if v in ("low",):
            return Severity.low
        if v in ("info", "informational", "none"):
            return Severity.info
        return Severity.medium

    @staticmethod
    def _platform(value: str) -> Platform:
        """Best-effort platform detection from OS string."""
        v = value.lower()
        if "windows" in v:
            return Platform.windows
        if "linux" in v:
            return Platform.linux
        if "mac" in v or "darwin" in v:
            return Platform.macos
        return Platform.unknown

    @staticmethod
    def _bool_internet_facing(value: str) -> bool:
        """True if value is a non-empty, non-null IP-like string."""
        v = value.strip()
        return bool(v) and v.lower() not in ("", "n/a", "null", "none", "0.0.0.0")

    @staticmethod
    def _infer_node_type(raw_id: str) -> NodeType:
        """Infer NodeType from hostname/ID patterns. Defaults to Endpoint."""
        name = raw_id.lower()
        if any(p in name for p in ("-db", "db-", "-sql", "sql-", "-database", "sqlserver", "-sis", "powerschool")):
            return NodeType.database
        if any(p in name for p in ("-dc", "dc-", "dc01", "dc02", "\\dc", "-ad-", "adserver", "-domain")):
            return NodeType.server
        if any(p in name for p in ("-srv", "-server", "server-", "-svc", "-mail", "-exchange",
                                    "-web", "-app", "-file", "-backup", "-print", "-proxy")):
            return NodeType.server
        return NodeType.endpoint
