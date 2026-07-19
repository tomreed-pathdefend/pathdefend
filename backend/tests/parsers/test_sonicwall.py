"""
Tests for SonicWall firewall traffic parser.
"""
import pytest
from app.parsers.network.sonicwall import SonicWallParser
from app.parsers.schema import EdgeType
from .conftest import load_fixture


@pytest.fixture
def parser():
    return SonicWallParser()


@pytest.fixture
def result(parser):
    content = load_fixture("sonicwall", "traffic.csv")
    return parser.parse(content, "csv")


class TestSonicWallParser:
    def test_produces_connections(self, result):
        assert len(result.connections) > 0

    def test_no_assets_or_alerts(self, result):
        assert result.assets == []
        assert result.alerts == []

    def test_filtered_rows_excluded(self, result):
        # 18 rows: 12 allowed unique, 3 denied, 1 duplicate, 1 empty dst_ip, 1 loopback
        assert len(result.connections) == 12

    def test_deny_actions_filtered(self, result):
        # Sources from denied rows must not appear
        denied_sources = {"10.1.1.50", "10.1.1.51", "10.1.1.52"}
        sources = {c.source_raw_id for c in result.connections}
        assert sources.isdisjoint(denied_sources)

    def test_deduplication(self, result):
        keys = [(c.source_raw_id, c.target_raw_id, c.edge_type) for c in result.connections]
        assert len(keys) == len(set(keys))

    def test_ssh_edge_type(self, result):
        ssh = [c for c in result.connections if c.edge_type == EdgeType.ssh]
        assert len(ssh) >= 1

    def test_rdp_edge_type(self, result):
        rdp = [c for c in result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp) >= 1

    def test_sql_edge_type(self, result):
        sql = [c for c in result.connections if c.edge_type == EdgeType.sql]
        assert len(sql) >= 2  # ports 1433 and 3306

    def test_smb_edge_type(self, result):
        smb = [c for c in result.connections if c.edge_type == EdgeType.smb]
        assert len(smb) >= 1

    def test_loopback_excluded(self, result):
        targets = {c.target_raw_id for c in result.connections}
        assert "127.0.0.1" not in targets

    def test_connections_are_directional(self, result):
        assert all(not c.is_bidirectional for c in result.connections)

    def test_auto_detect(self):
        content = load_fixture("sonicwall", "traffic.csv")
        score = SonicWallParser.detect(content, "csv")
        assert score >= 0.5
