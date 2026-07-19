"""
Tests for the GCP VPC Flow Logs parser.
"""

import pytest
from app.parsers.network.gcp_vpc_flow import GcpVpcFlowParser
from app.parsers.base import ParseResult
from .conftest import load_fixture


class TestGcpVpcFlowParser:
    def setup_method(self):
        self.parser = GcpVpcFlowParser()
        self.content = load_fixture("gcp_vpc_flow", "flows.json")
        self.result = self.parser.parse(self.content, "json")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []

    def test_denied_excluded(self):
        # Fixture has 12 entries; 2 are DENIED, 2 are duplicates of ALLOWED entries.
        # After filtering and dedup, should have 8 unique connections.
        assert len(self.result.connections) == 8

    def test_deduplication(self):
        pairs = [
            (c.source_raw_id, c.target_raw_id, c.edge_type)
            for c in self.result.connections
        ]
        assert len(pairs) == len(set(pairs))

    def test_ssh_edge_type(self):
        from app.parsers.schema import EdgeType
        ssh_conns = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh_conns) >= 1

    def test_rdp_edge_type(self):
        from app.parsers.schema import EdgeType
        rdp = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp) >= 1

    def test_auto_detect(self):
        from app.parsers import auto_detect
        parser = auto_detect(self.content, "json")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "gcp_vpc_flow"
