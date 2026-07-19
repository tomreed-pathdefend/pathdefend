import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("carbon_black", "endpoints.csv")


@pytest.fixture
def result(content):
    return get_parser("carbon_black").parse(content, "csv")


class TestCarbonBlackParser:
    def test_parses_expected_row_count(self, result):
        assert len(result.assets) == 3

    def test_no_errors(self, result):
        assert result.errors == []

    def test_windows_endpoint(self, result):
        a = next(a for a in result.assets if a.raw_id == "cb-001")
        assert a.platform == Platform.windows
        assert a.asset_type == NodeType.endpoint
        assert a.criticality == Severity.medium
        assert "Finance" in a.technology_stack

    def test_linux_server_internet_facing(self, result):
        a = next(a for a in result.assets if a.raw_id == "cb-002")
        assert a.platform == Platform.linux
        assert a.is_internet_facing is True

    def test_quarantined_is_critical(self, result):
        a = next(a for a in result.assets if a.raw_id == "cb-003")
        assert a.criticality == Severity.critical

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "carbon_black"
