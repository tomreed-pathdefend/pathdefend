import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("crowdstrike", "hosts.csv")


@pytest.fixture
def result(content):
    return get_parser("crowdstrike").parse(content, "csv")


class TestCrowdStrikeParser:
    def test_parses_expected_row_count(self, result):
        assert len(result.assets) == 4

    def test_no_errors(self, result):
        assert result.errors == []

    def test_windows_endpoint(self, result):
        a = next(a for a in result.assets if a.raw_id == "cs-001")
        assert a.platform == Platform.windows
        assert a.asset_type == NodeType.endpoint
        assert a.is_internet_facing is False
        assert "Finance" in a.technology_stack
        assert "VIP" in a.technology_stack

    def test_linux_server_internet_facing(self, result):
        a = next(a for a in result.assets if a.raw_id == "cs-002")
        assert a.platform == Platform.linux
        assert a.is_internet_facing is True
        assert "web" in a.technology_stack
        assert "prod" in a.technology_stack

    def test_contained_status_is_critical(self, result):
        a = next(a for a in result.assets if a.raw_id == "cs-003")
        assert a.criticality == Severity.critical

    def test_macos_platform(self, result):
        a = next(a for a in result.assets if a.raw_id == "cs-004")
        assert a.platform == Platform.macos

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "crowdstrike"

    def test_low_detect_score_for_wrong_format(self):
        from app.parsers.assets.crowdstrike import CrowdStrikeParser
        wrong = "DeviceId,DeviceName,OSPlatform\ndev-001,HOST,Windows"
        score = CrowdStrikeParser.detect(wrong, "csv")
        assert score < 0.3
