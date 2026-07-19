from app.parsers.network.windows_event_logon import WindowsEventLogonParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestWindowsEventLogonParser:
    def setup_method(self):
        self.parser = WindowsEventLogonParser()
        self.content = load_fixture("windows_event_logon", "events.csv")
        self.result = self.parser.parse(self.content, "csv")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []

    def test_failed_and_interactive_logons_excluded(self):
        # EventId 4625 (failed) and LogonType 2 (interactive) must be excluded
        # Fixture has 4 such rows; connections should be <= 13
        assert len(self.result.connections) <= 13

    def test_deduplication(self):
        pairs = [(c.source_raw_id, c.target_raw_id, c.edge_type) for c in self.result.connections]
        assert len(pairs) == len(set(pairs))

    def test_network_logon_is_kerberos(self):
        kerberos = [c for c in self.result.connections if c.edge_type == EdgeType.kerberos]
        assert len(kerberos) >= 1

    def test_rdp_logon_type(self):
        rdp = [c for c in self.result.connections if c.edge_type == EdgeType.rdp]
        assert len(rdp) >= 1

    def test_workstation_name_fallback(self):
        # Row where IpAddress="-" should use WorkstationName as source
        sources = {c.source_raw_id for c in self.result.connections}
        # At least one source should be a hostname, not an IP
        has_hostname_src = any(not c.source_raw_id[0].isdigit() for c in self.result.connections)
        assert has_hostname_src

    def test_auto_detect(self):
        from app.parsers import auto_detect
        parser = auto_detect(self.content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "windows_event_logon"
