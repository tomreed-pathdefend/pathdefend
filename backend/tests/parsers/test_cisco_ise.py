"""
Tests for the Cisco ISE RADIUS authentication log parser.
"""

from app.parsers.identity.cisco_ise import CiscoIseParser
from app.parsers.schema import EdgeType
from .conftest import load_fixture


class TestCiscoIseParser:
    def setup_method(self):
        self.parser = CiscoIseParser()
        self.content = load_fixture("cisco_ise", "auth_log.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []

    def test_failed_auth_filtered(self):
        # Fixture: 10 normal passed + 2 missing-framed_ip passed + 1 duplicate passed = 13 passed,
        # minus 3 AuthenticationFailed rows (excluded) and 1 duplicate (deduped) = 12 unique.
        assert len(self.result.connections) == 12

    def test_deduplication(self):
        pairs = [(c.source_raw_id, c.target_raw_id) for c in self.result.connections]
        assert len(pairs) == len(set(pairs))

    def test_edge_type_is_kerberos(self):
        for c in self.result.connections:
            assert c.edge_type == EdgeType.kerberos

    def test_calling_station_fallback(self):
        # Rows with empty framed_ip_address should use calling_station_id (MAC) as source_raw_id.
        # The fixture has two such rows: device-printer-01 and device-camera-01.
        mac_sources = {
            c.source_raw_id for c in self.result.connections
            if ":" in c.source_raw_id
        }
        assert len(mac_sources) >= 2

    def test_failed_auth_sources_absent(self):
        # The three failed-auth source IPs must not appear in connections
        failed_sources = {"10.0.1.90", "10.0.1.91", "10.0.1.92"}
        sources = {c.source_raw_id for c in self.result.connections}
        assert sources.isdisjoint(failed_sources)

    def test_connections_are_directional(self):
        for c in self.result.connections:
            assert c.is_bidirectional is False

    def test_auto_detect(self):
        from app.parsers import auto_detect
        parser = auto_detect(self.content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "cisco_ise"

    def test_auto_detect_score_above_threshold(self):
        score = CiscoIseParser.detect(self.content, "csv")
        assert score >= 0.5
