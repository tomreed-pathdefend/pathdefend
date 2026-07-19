"""
Tests for the Cisco Meraki traffic parser.
"""

from app.parsers.network.cisco_meraki import CiscoMerakiParser
from app.parsers.schema import EdgeType
from .conftest import load_fixture


class TestCiscoMerakiParser:
    def setup_method(self):
        self.parser = CiscoMerakiParser()
        self.content = load_fixture("cisco_meraki", "traffic.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []

    def test_filtered_rows_excluded(self):
        # 3 block/deny rows + 2 empty dst_ip rows are excluded.
        # After deduplication of 1 duplicate, 12 unique connections remain.
        assert len(self.result.connections) == 12

    def test_deduplication(self):
        pairs = [
            (c.source_raw_id, c.target_raw_id, c.edge_type)
            for c in self.result.connections
        ]
        assert len(pairs) == len(set(pairs))

    def test_ssh_edge_type(self):
        ssh = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh) >= 1

    def test_rdp_edge_type(self):
        rdp = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp) >= 1

    def test_block_disposition_filtered(self):
        # Rows with disposition "block" or "deny" must not appear
        blocked_sources = {"10.0.1.30", "10.0.1.31", "10.0.1.32"}
        sources = {c.source_raw_id for c in self.result.connections}
        assert sources.isdisjoint(blocked_sources)

    def test_connections_are_directional(self):
        for c in self.result.connections:
            assert c.is_bidirectional is False

    def test_auto_detect(self):
        from app.parsers import auto_detect
        parser = auto_detect(self.content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "cisco_meraki"

    def test_auto_detect_score_above_threshold(self):
        score = CiscoMerakiParser.detect(self.content, "csv")
        assert score >= 0.5
