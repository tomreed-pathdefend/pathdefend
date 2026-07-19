import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("sentinelone", "endpoints.csv")


@pytest.fixture
def result(content):
    return get_parser("sentinelone").parse(content, "csv")


class TestSentinelOneParser:
    def test_parses_expected_row_count(self, result):
        assert len(result.assets) == 4

    def test_no_errors(self, result):
        assert result.errors == []

    def test_windows_endpoint(self, result):
        a = next(a for a in result.assets if a.raw_id == "s1-001")
        assert a.platform == Platform.windows
        assert a.asset_type == NodeType.endpoint
        assert a.criticality == Severity.medium
        assert "Finance" in a.technology_stack

    def test_server_type(self, result):
        a = next(a for a in result.assets if a.raw_id == "s1-002")
        assert a.asset_type == NodeType.server
        assert a.is_internet_facing is True

    def test_threat_name_bumps_criticality(self, result):
        a = next(a for a in result.assets if a.raw_id == "s1-004")
        assert a.criticality == Severity.high

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "sentinelone"
