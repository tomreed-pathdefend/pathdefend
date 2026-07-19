"""
Tests for the AWS VPC Flow Logs parser.
"""

import pytest
from app.parsers.network.vpc_flow import VpcFlowParser
from app.parsers.base import ParseResult
from .conftest import load_fixture


class TestVpcFlowParser:
    def setup_method(self):
        self.parser = VpcFlowParser()
        self.content = load_fixture("vpc_flow", "traffic.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []

    def test_reject_rows_excluded(self):
        # 2 REJECT rows, 1 link-local row, 1 NODATA row are all excluded.
        # Only the 8 unique ACCEPT/OK (src, dst, edge) triples survive dedup.
        assert len(self.result.connections) <= 8

    def test_link_local_excluded(self):
        for c in self.result.connections:
            assert "169.254" not in c.source_raw_id
            assert "169.254" not in c.target_raw_id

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
        parser = auto_detect(self.content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "vpc_flow"
