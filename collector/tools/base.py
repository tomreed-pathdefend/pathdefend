"""
Base classes for all PathDefend Collector tool modules.
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class CollectionResult:
    tool_slug: str          # e.g. "defender_endpoint"
    parser_slug: str        # e.g. "defender_endpoint" (what PathDefend expects)
    content: str            # file content (CSV string or JSON string)
    content_type: str       # "text/csv" or "application/json"
    upload_name: str        # display name shown in PathDefend UI
    row_count: int = 0      # number of rows / devices / records collected
    errors: list[str] = field(default_factory=list)


class ToolError(Exception):
    """Raised when a tool collection fails and should be skipped for this run."""
    pass


class BaseTool(ABC):
    def __init__(self, config: dict):
        self.config = config

    @abstractmethod
    def test(self) -> tuple[bool, str]:
        """
        Test connectivity to the tool.
        Returns (success: bool, message: str).
        message should be human-readable: "583 devices found" or "connection refused".
        """
        ...

    @abstractmethod
    def collect(self) -> list[CollectionResult]:
        """
        Collect data from the tool.
        Returns one or more CollectionResult objects.
        Active Directory returns two (computers + users).
        FortiGate with log_type="both" returns two (traffic + utm).
        All others return exactly one item.
        Raises ToolError on unrecoverable failure.
        """
        ...
