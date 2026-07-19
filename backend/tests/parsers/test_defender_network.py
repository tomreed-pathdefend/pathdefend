import pytest
from app.parsers.network.defender_network import DefenderNetworkParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestDefenderNetworkParser:
    def setup_method(self):
        self.parser = DefenderNetworkParser()
        self.content = load_fixture("defender_network", "network_events.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []
        assert self.result.vulns == []

    def test_filtered_rows_excluded(self):
        # ConnectionFailed rows must not appear
        remote_ips = {c.target_raw_id for c in self.result.connections}
        # 10.0.9.10 and 10.0.9.20 are only in ConnectionFailed rows
        assert "10.0.9.10" not in remote_ips
        assert "10.0.9.20" not in remote_ips

    def test_deduplication(self):
        # Each (source, target, edge_type) triple must be unique
        keys = [(c.source_raw_id, c.target_raw_id, c.edge_type) for c in self.result.connections]
        assert len(keys) == len(set(keys))

    def test_ssh_edge_type(self):
        ssh_conns = [c for c in self.result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh_conns) >= 1

    def test_rdp_edge_type(self):
        rdp_conns = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp_conns) >= 1

    def test_device_id_used_as_source_when_present(self):
        # dev-001 should appear as source, not WIN-HOST-01
        sources = {c.source_raw_id for c in self.result.connections}
        assert "dev-001" in sources

    def test_device_name_fallback_when_no_device_id(self):
        # WIN-HOST-NOID has no DeviceId — should fall back to DeviceName
        sources = {c.source_raw_id for c in self.result.connections}
        assert "WIN-HOST-NOID" in sources

    def test_auto_detect(self):
        score = DefenderNetworkParser.detect(self.content, "csv")
        assert score >= 0.5
        instance = DefenderNetworkParser()
        assert instance.PRODUCT_SLUG == "defender_network"
