import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("defender_alerts", "alerts.json")


@pytest.fixture
def result(content):
    return get_parser("defender_alerts").parse(content, "json")


class TestDefenderAlertsParser:
    def test_parses_expected_count(self, result):
        assert len(result.alerts) == 3

    def test_no_errors(self, result):
        assert result.errors == []

    def test_mitre_technique_first_in_list(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "dev-001")
        assert a.mitre_technique == "T1003"
        assert a.category == "CredentialAccess"
        assert a.severity == Severity.high

    def test_single_technique(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "dev-002")
        assert a.mitre_technique == "T1059.001"
        assert a.severity == Severity.medium

    def test_empty_techniques_falls_back_to_t0000(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "dev-003")
        assert a.mitre_technique == "T0000"
        # Empty category falls back to title
        assert a.category == "Lateral Movement Detected"

    def test_auto_detect_json(self, content):
        parser = auto_detect(content, "json")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "defender_alerts"

    def test_invalid_json_returns_error(self):
        result = get_parser("defender_alerts").parse("not json", "json")
        assert len(result.errors) >= 1
        assert result.alerts == []
