import pytest
from app.parsers.network.crowdstrike_network import CrowdStrikeNetworkParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestCrowdStrikeNetworkParser:
    def setup_method(self):
        self.parser = CrowdStrikeNetworkParser()
        self.content = load_fixture("crowdstrike_network", "network_events.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []
        assert self.result.vulns == []

    def test_filtered_rows_excluded(self):
        # DnsRequest rows have no RemoteAddressIP4 — they must not produce connections
        # DnsRequest rows have empty RemoteAddressIP4, so no connection from those aids
        # (cs-aid-008, cs-aid-009, cs-aid-010 only appear in DnsRequest rows)
        sources = {c.source_raw_id for c in self.result.connections}
        targets = {c.target_raw_id for c in self.result.connections}
        assert "cs-aid-008" not in sources
        assert "cs-aid-009" not in sources
        assert "cs-aid-010" not in sources

    def test_deduplication(self):
        # Each (aid, remote_ip, edge_type) triple must be unique
        # The fixture has a duplicate row for cs-aid-001 → 10.0.1.20 port 22
        ssh_from_001 = [
            c for c in self.result.connections
            if c.source_raw_id == "cs-aid-001"
            and c.target_raw_id == "10.0.1.20"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_from_001) == 1

    def test_ssh_edge_type(self):
        ssh_conns = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh_conns) >= 1

    def test_rdp_edge_type(self):
        rdp_conns = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp_conns) >= 1

    def test_inbound_direction_swaps_source_target(self):
        # NetworkReceiveAcceptIP4 with ConnectionDirection=2 → remote is source
        # cs-aid-006 receives from 10.0.6.10 on port 22
        inbound_ssh = [
            c for c in self.result.connections
            if c.target_raw_id == "cs-aid-006" and c.edge_type == EdgeType.ssh
        ]
        assert len(inbound_ssh) >= 1
        assert inbound_ssh[0].source_raw_id == "10.0.6.10"

    def test_auto_detect(self):
        score = CrowdStrikeNetworkParser.detect(self.content, "csv")
        assert score >= 0.5
        instance = CrowdStrikeNetworkParser()
        assert instance.PRODUCT_SLUG == "crowdstrike_network"
