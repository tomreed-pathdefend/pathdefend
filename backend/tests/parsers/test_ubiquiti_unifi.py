"""
Tests for Ubiquiti UniFi traffic and IDS/IPS log parser.
"""
import pytest
from app.parsers.network.ubiquiti_unifi import UbiquitiUniFiParser
from app.parsers.schema import EdgeType, Severity
from .conftest import load_fixture


@pytest.fixture
def parser():
    return UbiquitiUniFiParser()


@pytest.fixture
def result(parser):
    content = load_fixture("ubiquiti_unifi", "traffic.csv")
    return parser.parse(content, "csv")


class TestUbiquitiUniFiTrafficParser:
    def test_produces_connections(self, result):
        assert len(result.connections) > 0

    def test_no_assets(self, result):
        assert result.assets == []

    def test_filtered_rows_excluded(self, result):
        # 18 rows: 12 unique allowed, 3 denied, 1 duplicate, 1 empty dst, 1 loopback
        assert len(result.connections) == 12

    def test_deny_actions_filtered(self, result):
        denied_sources = {"10.1.1.50", "10.1.1.51", "10.1.1.52"}
        sources = {c.source_raw_id for c in result.connections}
        assert sources.isdisjoint(denied_sources)

    def test_deduplication(self, result):
        keys = [(c.source_raw_id, c.target_raw_id, c.edge_type) for c in result.connections]
        assert len(keys) == len(set(keys))

    def test_ssh_edge_type(self, result):
        assert any(c.edge_type == EdgeType.ssh for c in result.connections)

    def test_rdp_edge_type(self, result):
        assert any(c.edge_type == EdgeType.rdp for c in result.connections)

    def test_sql_edge_type(self, result):
        sql = [c for c in result.connections if c.edge_type == EdgeType.sql]
        assert len(sql) >= 2

    def test_loopback_excluded(self, result):
        assert "127.0.0.1" not in {c.target_raw_id for c in result.connections}

    def test_connections_directional(self, result):
        assert all(not c.is_bidirectional for c in result.connections)

    def test_auto_detect(self):
        content = load_fixture("ubiquiti_unifi", "traffic.csv")
        score = UbiquitiUniFiParser.detect(content, "csv")
        assert score >= 0.5


class TestUbiquitiUniFiIdsParser:
    IDS_CSV = """timestamp,src_ip,dst_ip,signature,category,severity,action,network
2026-06-01T08:00:01,203.0.113.5,10.1.1.20,ET EXPLOIT Apache Log4j RCE,exploit,high,drop,WAN
2026-06-01T08:00:02,203.0.113.6,10.1.1.21,ET SCAN Nmap SYN Scan,recon,medium,drop,WAN
2026-06-01T08:00:03,203.0.113.7,10.1.1.22,ET MALWARE CobaltStrike Beacon,malware,critical,drop,WAN
2026-06-01T08:00:04,203.0.113.8,10.1.1.23,ET POLICY Cleartext Password,policy,low,alert,WAN
"""

    def test_ids_produces_alerts(self):
        parser = UbiquitiUniFiParser()
        result = parser.parse(self.IDS_CSV, "csv")
        assert len(result.alerts) == 4

    def test_ids_no_connections(self):
        parser = UbiquitiUniFiParser()
        result = parser.parse(self.IDS_CSV, "csv")
        assert result.connections == []

    def test_ids_severity_mapping(self):
        parser = UbiquitiUniFiParser()
        result = parser.parse(self.IDS_CSV, "csv")
        critical = [a for a in result.alerts if a.severity == Severity.critical]
        assert len(critical) == 1

    def test_ids_signature_as_category(self):
        parser = UbiquitiUniFiParser()
        result = parser.parse(self.IDS_CSV, "csv")
        assert any("Log4j" in (a.category or "") for a in result.alerts)
