"""
Tests for the Microsoft Intune parser.

Fixture: tests/parsers/fixtures/intune/devices.csv
  - 16 rows total
  - 8 compliant Windows      (criticality=low)
  - 3 non-compliant Windows  (criticality=high)
  - 2 compliant macOS        (criticality=low)
  - 2 iOS in grace period    (criticality=medium)
  - 1 duplicate Device ID (row 16 duplicates row 1)
  → Expected unique assets: 15
"""

import pytest
from app.parsers.assets.intune import IntuneParser
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("intune", "devices.csv")


@pytest.fixture
def result(content):
    return IntuneParser().parse(content, "csv")


class TestIntuneParser:
    def test_parses_expected_count(self, result):
        # 16 rows minus 1 duplicate = 15 unique assets
        assert len(result.assets) == 15

    def test_no_errors(self, result):
        assert result.errors == []

    def test_deduplication(self, result):
        raw_ids = [a.raw_id for a in result.assets]
        assert len(raw_ids) == len(set(raw_ids)), "Duplicate raw_ids found"

    def test_compliant_is_low(self, result):
        compliant = next(a for a in result.assets if a.raw_id == "DEV-W-001")
        assert compliant.criticality == Severity.low

    def test_noncompliant_is_high(self, result):
        noncompliant = next(a for a in result.assets if a.raw_id == "DEV-W-009")
        assert noncompliant.criticality == Severity.high

    def test_grace_period_is_medium(self, result):
        grace = next(a for a in result.assets if a.raw_id == "DEV-I-001")
        assert grace.criticality == Severity.medium

    def test_multiple_noncompliant_are_high(self, result):
        noncompliant_ids = {"DEV-W-009", "DEV-W-010", "DEV-W-011"}
        for asset in result.assets:
            if asset.raw_id in noncompliant_ids:
                assert asset.criticality == Severity.high, f"{asset.raw_id} should be high"

    def test_windows_platform(self, result):
        win = next(a for a in result.assets if a.raw_id == "DEV-W-001")
        assert win.platform == Platform.windows

    def test_macos_platform(self, result):
        mac = next(a for a in result.assets if a.raw_id == "DEV-M-001")
        assert mac.platform == Platform.macos

    def test_technology_stack_includes_ownership(self, result):
        # DEV-W-001 has Ownership=Corporate
        asset = next(a for a in result.assets if a.raw_id == "DEV-W-001")
        assert "Corporate" in asset.technology_stack

    def test_technology_stack_includes_managed_by(self, result):
        # DEV-W-001 has Managed By=Intune
        asset = next(a for a in result.assets if a.raw_id == "DEV-W-001")
        assert "Intune" in asset.technology_stack

    def test_personal_ownership_in_stack(self, result):
        # DEV-W-007 has Ownership=Personal
        asset = next(a for a in result.assets if a.raw_id == "DEV-W-007")
        assert "Personal" in asset.technology_stack

    def test_is_not_internet_facing(self, result):
        for asset in result.assets:
            assert asset.is_internet_facing is False

    def test_no_vulns_or_alerts(self, result):
        assert result.vulns == []
        assert result.alerts == []

    def test_auto_detect(self, content):
        # Verify the parser's own detect() method scores highly on its fixture
        score = IntuneParser.detect(content, "csv")
        assert score >= 0.5, f"Expected detect score >= 0.5, got {score}"
        assert IntuneParser.PRODUCT_SLUG == "intune"
