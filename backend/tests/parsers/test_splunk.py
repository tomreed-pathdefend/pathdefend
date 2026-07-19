import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("splunk", "alerts.csv")


@pytest.fixture
def result(content):
    return get_parser("splunk").parse(content, "csv")


class TestSplunkParser:
    def test_parses_expected_count(self, result):
        assert len(result.alerts) == 4

    def test_no_errors(self, result):
        assert result.errors == []

    def test_dest_preferred_over_src(self, result):
        # All rows have dest populated
        asset_ids = {a.raw_asset_id for a in result.alerts}
        assert "10.0.0.10" in asset_ids

    def test_mitre_technique_from_column(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "10.0.0.10")
        assert a.mitre_technique == "T1003"
        assert a.severity == Severity.high

    def test_urgency_fallback_for_severity(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "10.0.0.11")
        assert a.severity == Severity.high  # urgency=high

    def test_mitre_from_rule_column(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "10.0.0.12")
        assert a.mitre_technique == "T1046"

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "splunk"
