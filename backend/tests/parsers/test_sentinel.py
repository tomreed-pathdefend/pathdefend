import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("sentinel", "incidents.json")


@pytest.fixture
def result(content):
    return get_parser("sentinel").parse(content, "json")


class TestSentinelParser:
    def test_parses_expected_count(self, result):
        assert len(result.alerts) == 3

    def test_no_errors(self, result):
        assert result.errors == []

    def test_host_entity_preferred_over_ip(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "WIN-SERVER-01")
        assert a.mitre_technique == "T1110"
        assert a.category == "CredentialAccess"
        assert a.severity == Severity.high

    def test_ip_entity_fallback(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "10.0.0.6")
        assert a.severity == Severity.medium
        # No techniques in list — should scan raw JSON and find nothing, fall back T0000
        assert a.mitre_technique == "T0000"

    def test_no_entities_uses_incident_id(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "inc-003")
        assert a.mitre_technique == "T1041"

    def test_auto_detect(self, content):
        parser = auto_detect(content, "json")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "sentinel"

    def test_rejects_csv_format(self):
        from app.parsers.alerts.sentinel import SentinelParser
        score = SentinelParser.detect("col1,col2\nval1,val2", "csv")
        assert score == 0.0
