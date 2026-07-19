import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("sophos", "devices.csv")


@pytest.fixture
def result(content):
    return get_parser("sophos").parse(content, "csv")


class TestSophosParser:
    def test_parses_expected_row_count(self, result):
        assert len(result.assets) == 3

    def test_no_errors(self, result):
        assert result.errors == []

    def test_good_health_is_low_criticality(self, result):
        a = next(a for a in result.assets if a.raw_id == "sop-001")
        assert a.criticality == Severity.low
        assert a.platform == Platform.windows
        assert "Finance" in a.technology_stack

    def test_bad_health_is_high_criticality(self, result):
        a = next(a for a in result.assets if a.raw_id == "sop-002")
        assert a.criticality == Severity.high
        assert a.asset_type == NodeType.server

    def test_fair_health_is_medium(self, result):
        a = next(a for a in result.assets if a.raw_id == "sop-003")
        assert a.criticality == Severity.medium
        assert a.platform == Platform.macos

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "sophos"
