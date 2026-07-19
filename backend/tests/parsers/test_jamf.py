"""
Tests for the Jamf Pro parser.

Fixture: tests/parsers/fixtures/jamf/computers.csv
  - 15 rows total
  - 10 managed Macs (criticality=low)
  - 2 unmanaged Macs (criticality=high)
  - 2 Windows machines (criticality=low)
  - 1 duplicate UDID (row 15 duplicates row 1)
  → Expected unique assets: 14
"""

import pytest
from app.parsers.assets.jamf import JamfParser
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("jamf", "computers.csv")


@pytest.fixture
def result(content):
    return JamfParser().parse(content, "csv")


class TestJamfParser:
    def test_parses_expected_count(self, result):
        # 15 rows minus 1 duplicate = 14 unique assets
        assert len(result.assets) == 14

    def test_no_errors(self, result):
        assert result.errors == []

    def test_no_vulns_or_alerts(self, result):
        assert result.vulns == []
        assert result.alerts == []

    def test_deduplication(self, result):
        raw_ids = [a.raw_id for a in result.assets]
        assert len(raw_ids) == len(set(raw_ids)), "Duplicate raw_ids found"

    def test_unmanaged_is_high_criticality(self, result):
        unmanaged = [a for a in result.assets if a.raw_id in ("AAAA-0011", "AAAA-0012")]
        assert len(unmanaged) == 2
        for asset in unmanaged:
            assert asset.criticality == Severity.high, f"{asset.raw_id} should be high"

    def test_managed_is_low_criticality(self, result):
        managed = [a for a in result.assets if a.raw_id == "AAAA-0001"]
        assert len(managed) == 1
        assert managed[0].criticality == Severity.low

    def test_macos_platform(self, result):
        mac = next(a for a in result.assets if a.raw_id == "AAAA-0001")
        assert mac.platform == Platform.macos

    def test_windows_platform(self, result):
        win = next(a for a in result.assets if a.raw_id == "AAAA-0013")
        assert win.platform == Platform.windows

    def test_technology_stack_includes_department(self, result):
        # mac-eng-01: Department=Engineering, Building=HQ, Site=Main
        eng = next(a for a in result.assets if a.raw_id == "AAAA-0001")
        assert "Engineering" in eng.technology_stack

    def test_technology_stack_includes_building(self, result):
        eng = next(a for a in result.assets if a.raw_id == "AAAA-0001")
        assert "HQ" in eng.technology_stack

    def test_technology_stack_includes_site(self, result):
        eng = next(a for a in result.assets if a.raw_id == "AAAA-0001")
        assert "Main" in eng.technology_stack

    def test_all_are_endpoints(self, result):
        for asset in result.assets:
            assert asset.asset_type == NodeType.endpoint

    def test_is_not_internet_facing(self, result):
        for asset in result.assets:
            assert asset.is_internet_facing is False

    def test_os_version_populated(self, result):
        mac = next(a for a in result.assets if a.raw_id == "AAAA-0001")
        assert mac.os_version == "13.6.1"

    def test_auto_detect(self, content):
        # Verify the parser's own detect() method scores highly on its fixture
        score = JamfParser.detect(content, "csv")
        assert score >= 0.5, f"Expected detect score >= 0.5, got {score}"
        assert JamfParser.PRODUCT_SLUG == "jamf"
