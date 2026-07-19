import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.base import ParseResult
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("defender_endpoint", "devices.csv")


@pytest.fixture
def result(content):
    return get_parser("defender_endpoint").parse(content, "csv")


class TestDefenderEndpointParser:
    def test_parses_expected_row_count(self, result):
        assert len(result.assets) == 5

    def test_no_fatal_errors(self, result):
        assert result.errors == []

    def test_windows_endpoint_fields(self, result):
        a = next(a for a in result.assets if a.raw_id == "dev-001")
        assert a.platform == Platform.windows
        assert a.asset_type == NodeType.endpoint
        assert a.criticality == Severity.high
        assert a.is_internet_facing is False
        assert "Finance" in a.technology_stack
        assert "sales" in a.technology_stack
        assert "marketing" in a.technology_stack

    def test_windows_server_asset_type(self, result):
        a = next(a for a in result.assets if a.raw_id == "dev-002")
        assert a.asset_type == NodeType.server
        assert a.criticality == Severity.critical
        assert a.is_internet_facing is True

    def test_macos_platform(self, result):
        a = next(a for a in result.assets if a.raw_id == "dev-003")
        assert a.platform == Platform.macos
        assert a.criticality == Severity.medium  # ExposureLevel fallback

    def test_linux_internet_facing(self, result):
        a = next(a for a in result.assets if a.raw_id == "dev-004")
        assert a.platform == Platform.linux
        assert a.is_internet_facing is True

    def test_empty_risk_score_defaults_to_medium(self, result):
        a = next(a for a in result.assets if a.raw_id == "dev-005")
        assert a.criticality == Severity.medium

    def test_auto_detect_high_confidence(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "defender_endpoint"

    def test_detect_score(self, content):
        from app.parsers.assets.defender_endpoint import DefenderEndpointParser
        score = DefenderEndpointParser.detect(content, "csv")
        assert score >= 0.7

    def test_produces_no_vulns_or_alerts(self, result):
        assert result.vulns == []
        assert result.alerts == []
