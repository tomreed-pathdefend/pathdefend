import pytest
from app.parsers.network.sentinelone_network import SentinelOneNetworkParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestSentinelOneNetworkParser:
    def setup_method(self):
        self.parser = SentinelOneNetworkParser()
        self.content = load_fixture("sentinelone_network", "network_activity.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []
        assert self.result.vulns == []

    def test_filtered_rows_excluded(self):
        # Rows with empty Destination IP must be excluded
        # Rows with 127.0.0.1 as Destination IP must be excluded
        targets = {c.target_raw_id for c in self.result.connections}
        assert "127.0.0.1" not in targets
        # s1-eid-007 and s1-eid-008 only had empty Destination IP rows
        sources = {c.source_raw_id for c in self.result.connections}
        assert "s1-eid-007" not in sources
        assert "s1-eid-008" not in sources

    def test_deduplication(self):
        # The fixture has a duplicate row for s1-eid-001 → 10.0.1.20 port 22
        ssh_from_eid001 = [
            c for c in self.result.connections
            if c.source_raw_id == "s1-eid-001"
            and c.target_raw_id == "10.0.1.20"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_from_eid001) == 1

    def test_ssh_edge_type(self):
        ssh_conns = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh_conns) >= 1

    def test_rdp_edge_type(self):
        rdp_conns = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp_conns) >= 1

    def test_endpoint_id_used_as_source(self):
        sources = {c.source_raw_id for c in self.result.connections}
        assert "s1-eid-001" in sources

    def test_auto_detect(self):
        score = SentinelOneNetworkParser.detect(self.content, "csv")
        assert score >= 0.5
        instance = SentinelOneNetworkParser()
        assert instance.PRODUCT_SLUG == "sentinelone_network"
