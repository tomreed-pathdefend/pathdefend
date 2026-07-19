import pytest
from app.parsers.network.cortex_xdr_network import CortexXDRNetworkParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestCortexXDRNetworkParser:
    def setup_method(self):
        self.parser = CortexXDRNetworkParser()
        self.content = load_fixture("cortex_xdr_network", "network_events.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []
        assert self.result.vulns == []

    def test_filtered_rows_excluded(self):
        # Rows with empty remote_ip must be excluded (xdr-agt-008, xdr-agt-009)
        # Row with 127.0.0.1 remote_ip must be excluded (xdr-agt-010)
        targets = {c.target_raw_id for c in self.result.connections}
        sources = {c.source_raw_id for c in self.result.connections}
        assert "127.0.0.1" not in targets
        assert "xdr-agt-008" not in sources
        assert "xdr-agt-009" not in sources
        assert "xdr-agt-010" not in sources

    def test_deduplication(self):
        # The fixture has a duplicate row for xdr-agt-001 → 10.0.1.20 port 22
        ssh_from_agt001 = [
            c for c in self.result.connections
            if c.source_raw_id == "xdr-agt-001"
            and c.target_raw_id == "10.0.1.20"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_from_agt001) == 1

    def test_ssh_edge_type(self):
        ssh_conns = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh_conns) >= 1

    def test_rdp_edge_type(self):
        rdp_conns = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp_conns) >= 1

    def test_network_accept_action_kept(self):
        # xdr-agt-006 and xdr-agt-007 have action=NETWORK_ACCEPT — should be included
        sources = {c.source_raw_id for c in self.result.connections}
        assert "xdr-agt-006" in sources
        assert "xdr-agt-007" in sources

    def test_agent_id_used_as_source_when_present(self):
        sources = {c.source_raw_id for c in self.result.connections}
        assert "xdr-agt-001" in sources

    def test_auto_detect(self):
        score = CortexXDRNetworkParser.detect(self.content, "csv")
        assert score >= 0.5
        instance = CortexXDRNetworkParser()
        assert instance.PRODUCT_SLUG == "cortex_xdr_network"
