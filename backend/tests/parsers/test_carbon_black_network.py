import pytest
from app.parsers.network.carbon_black_network import CarbonBlackNetworkParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestCarbonBlackNetworkParser:
    def setup_method(self):
        self.parser = CarbonBlackNetworkParser()
        self.content = load_fixture("carbon_black_network", "network_connections.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []
        assert self.result.vulns == []

    def test_filtered_rows_excluded(self):
        # Rows with empty remote_ip and "0.0.0.0" must be excluded
        # cb-dev-007 and cb-dev-008 only have empty remote_ip rows
        # cb-dev-009 only has 0.0.0.0 row
        sources = {c.source_raw_id for c in self.result.connections}
        targets = {c.target_raw_id for c in self.result.connections}
        assert "0.0.0.0" not in targets
        assert "0.0.0.0" not in sources
        assert "cb-dev-007" not in sources
        assert "cb-dev-008" not in sources
        assert "cb-dev-009" not in sources

    def test_deduplication(self):
        # The fixture has a duplicate outbound row for cb-dev-001 → 10.0.1.20 port 22
        ssh_from_dev001 = [
            c for c in self.result.connections
            if c.source_raw_id == "cb-dev-001"
            and c.target_raw_id == "10.0.1.20"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_from_dev001) == 1

    def test_ssh_edge_type(self):
        ssh_conns = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh_conns) >= 1

    def test_rdp_edge_type(self):
        rdp_conns = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp_conns) >= 1

    def test_inbound_direction_swaps_source_target(self):
        # cb-dev-005 has inbound SSH from 10.0.5.10
        # source should be 10.0.5.10, target should be cb-dev-005
        inbound_ssh = [
            c for c in self.result.connections
            if c.target_raw_id == "cb-dev-005" and c.edge_type == EdgeType.ssh
        ]
        assert len(inbound_ssh) >= 1
        assert inbound_ssh[0].source_raw_id == "10.0.5.10"

    def test_outbound_direction_device_is_source(self):
        outbound_ssh = [
            c for c in self.result.connections
            if c.source_raw_id == "cb-dev-001" and c.edge_type == EdgeType.ssh
        ]
        assert len(outbound_ssh) >= 1
        assert outbound_ssh[0].target_raw_id == "10.0.1.20"

    def test_auto_detect(self):
        score = CarbonBlackNetworkParser.detect(self.content, "csv")
        assert score >= 0.5
        instance = CarbonBlackNetworkParser()
        assert instance.PRODUCT_SLUG == "carbon_black_network"
