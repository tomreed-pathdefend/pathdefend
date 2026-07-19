from app.parsers.network.okta_syslog import OktaSyslogParser
from .conftest import load_fixture
from app.parsers.schema import EdgeType


class TestOktaSyslogParser:
    def setup_method(self):
        self.parser = OktaSyslogParser()
        self.content = load_fixture("okta_syslog", "events.json")
        self.result = self.parser.parse(self.content, "json")

    def test_produces_connections(self):
        assert len(self.result.connections) > 0

    def test_no_assets_or_alerts(self):
        assert self.result.assets == []
        assert self.result.alerts == []

    def test_failed_events_excluded(self):
        # 2 FAILURE outcomes + 1 non-auth event = 3 filtered
        assert len(self.result.connections) <= 12

    def test_deduplication(self):
        pairs = [(c.source_raw_id, c.target_raw_id, c.edge_type) for c in self.result.connections]
        assert len(pairs) == len(set(pairs))

    def test_session_start_is_https(self):
        https = [c for c in self.result.connections if c.edge_type == EdgeType.https]
        assert len(https) >= 1

    def test_ad_auth_is_ldap(self):
        ldap = [c for c in self.result.connections if c.edge_type == EdgeType.ldap]
        assert len(ldap) >= 1

    def test_auto_detect(self):
        from app.parsers import auto_detect
        parser = auto_detect(self.content, "json")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "okta_syslog"

    def test_invalid_json_returns_error(self):
        result = self.parser.parse("not json", "json")
        assert len(result.errors) >= 1
        assert len(result.connections) == 0
