import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("crowdstrike_detections", "detections.csv")


@pytest.fixture
def result(content):
    return get_parser("crowdstrike_detections").parse(content, "csv")


class TestCrowdStrikeDetectionsParser:
    def test_parses_expected_count(self, result):
        assert len(result.alerts) == 4

    def test_no_errors(self, result):
        assert result.errors == []

    def test_technique_id_mapped(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "cs-001")
        assert a.mitre_technique == "T1003"
        assert a.category == "Credential Access"
        assert a.severity == Severity.high

    def test_subtechnique_preserved(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "cs-003")
        assert a.mitre_technique == "T1547.001"
        assert a.severity == Severity.low

    def test_critical_severity(self, result):
        a = next(a for a in result.alerts if a.raw_asset_id == "cs-004")
        assert a.severity == Severity.critical

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "crowdstrike_detections"
