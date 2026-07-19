"""
Tests for Google Chrome Management Console parser.
"""
import pytest
from app.parsers.assets.chrome_management import ChromeManagementParser
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def parser():
    return ChromeManagementParser()


@pytest.fixture
def result(parser):
    content = load_fixture("chrome_management", "devices.csv")
    return parser.parse(content, "csv")


class TestChromeManagementParser:
    def test_parses_expected_count(self, result):
        # 15 rows minus 1 duplicate = 14 unique devices
        assert len(result.assets) == 14

    def test_no_errors(self, result):
        assert result.errors == []

    def test_no_vulns_or_alerts(self, result):
        assert result.vulns == []
        assert result.alerts == []

    def test_deduplication(self, result):
        ids = [a.raw_id for a in result.assets]
        assert len(ids) == len(set(ids))

    def test_all_endpoints(self, result):
        assert all(a.asset_type == NodeType.endpoint for a in result.assets)

    def test_active_is_low_criticality(self, result):
        active = [a for a in result.assets if a.raw_id == "ASSET-001"]
        assert len(active) == 1
        assert active[0].criticality == Severity.low

    def test_disabled_is_high_criticality(self, result):
        disabled = [a for a in result.assets if a.raw_id == "ASSET-011"]
        assert len(disabled) == 1
        assert disabled[0].criticality == Severity.high

    def test_deprovisioned_is_high_criticality(self, result):
        deprovisioned = [a for a in result.assets if a.raw_id == "ASSET-012"]
        assert len(deprovisioned) == 1
        assert deprovisioned[0].criticality == Severity.high

    def test_pre_provisioned_is_medium_criticality(self, result):
        preprov = [a for a in result.assets if a.raw_id == "ASSET-014"]
        assert len(preprov) == 1
        assert preprov[0].criticality == Severity.medium

    def test_os_version_populated(self, result):
        device = next(a for a in result.assets if a.raw_id == "ASSET-001")
        assert device.os_version == "120.0.6099.234"

    def test_technology_stack_includes_org_unit(self, result):
        device = next(a for a in result.assets if a.raw_id == "ASSET-001")
        assert any("/Students" in t for t in device.technology_stack)

    def test_not_internet_facing(self, result):
        assert all(not a.is_internet_facing for a in result.assets)

    def test_auto_detect(self):
        content = load_fixture("chrome_management", "devices.csv")
        score = ChromeManagementParser.detect(content, "csv")
        assert score >= 0.5


class TestChromeManagementJsonParser:
    JSON_CONTENT = """{
        "chromeosdevices": [
            {"deviceId": "JSON-001", "serialNumber": "SN-001", "status": "ACTIVE",
             "osVersion": "120.0.6099.234", "orgUnitPath": "/Staff",
             "annotatedUser": "admin@district.edu"},
            {"deviceId": "JSON-002", "serialNumber": "SN-002", "status": "DISABLED",
             "osVersion": "118.0.5993.88", "orgUnitPath": "/Students"},
            {"deviceId": "JSON-001", "serialNumber": "SN-001", "status": "ACTIVE",
             "osVersion": "120.0.6099.234", "orgUnitPath": "/Staff"}
        ]
    }"""

    def test_json_parse(self):
        parser = ChromeManagementParser()
        result = parser.parse(self.JSON_CONTENT, "json")
        assert len(result.assets) == 2  # deduped

    def test_json_disabled_is_high(self):
        parser = ChromeManagementParser()
        result = parser.parse(self.JSON_CONTENT, "json")
        disabled = next(a for a in result.assets if a.raw_id == "JSON-002")
        assert disabled.criticality == Severity.high

    def test_json_detect_score(self):
        score = ChromeManagementParser.detect(self.JSON_CONTENT, "json")
        assert score >= 0.5
