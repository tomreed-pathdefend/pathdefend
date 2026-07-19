"""
Tests for PANW IoT Security parser.
"""
import pytest
from app.parsers.assets.panw_iot import PanwIotParser
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def parser():
    return PanwIotParser()


@pytest.fixture
def csv_result(parser):
    content = load_fixture("panw_iot", "devices.csv")
    return parser.parse(content, "csv")


class TestPanwIotParser:
    def test_parses_expected_count(self, csv_result):
        # 16 rows minus 1 duplicate = 15 unique devices
        assert len(csv_result.assets) == 15

    def test_no_parse_errors(self, csv_result):
        assert csv_result.errors == []

    def test_no_vulns_or_alerts(self, csv_result):
        assert csv_result.vulns == []
        assert csv_result.alerts == []

    def test_deduplication(self, csv_result):
        ids = [a.raw_id for a in csv_result.assets]
        assert len(ids) == len(set(ids))

    def test_plc_is_ot_type(self, csv_result):
        plc = next(a for a in csv_result.assets if "plc-line-01" in (a.raw_id or "").lower()
                   or a.raw_id == "AA:BB:CC:22:33:44")
        assert plc.asset_type == NodeType.ot

    def test_ot_category_is_ot_type(self, csv_result):
        ot = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:22:33:45")
        assert ot.asset_type == NodeType.ot

    def test_hmi_is_ot_type(self, csv_result):
        hmi = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:22:33:46")
        assert hmi.asset_type == NodeType.ot

    def test_camera_is_endpoint_type(self, csv_result):
        cam = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:11:22:33")
        assert cam.asset_type == NodeType.endpoint

    def test_router_is_server_type(self, csv_result):
        router = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:55:66:77")
        assert router.asset_type == NodeType.server

    def test_high_risk_score_is_critical(self, csv_result):
        # risk_score=91 → critical
        plc = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:22:33:44")
        assert plc.criticality == Severity.critical

    def test_medium_risk_score(self, csv_result):
        # risk_score=45 → medium (25–49 band)
        router = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:55:66:77")
        assert router.criticality == Severity.medium

    def test_low_risk_score(self, csv_result):
        # risk_score=15 → low
        printer = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:33:44:55")
        assert printer.criticality == Severity.low

    def test_windows_platform_detected(self, csv_result):
        # HMI has OS=Windows
        hmi = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:22:33:46")
        assert hmi.platform == Platform.windows

    def test_network_device_platform(self, csv_result):
        # Router has IOS XE — not windows/linux/mac → Platform.network
        router = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:55:66:77")
        assert router.platform == Platform.network

    def test_technology_stack_includes_profile_and_vendor(self, csv_result):
        cam = next(a for a in csv_result.assets if a.raw_id == "AA:BB:CC:11:22:33")
        assert "IP Camera" in cam.technology_stack
        assert "Hikvision" in cam.technology_stack

    def test_private_ip_not_internet_facing(self, csv_result):
        # All fixture IPs are RFC-1918 → none internet-facing
        assert all(not a.is_internet_facing for a in csv_result.assets)

    def test_auto_detect(self):
        content = load_fixture("panw_iot", "devices.csv")
        score = PanwIotParser.detect(content, "csv")
        assert score >= 0.5


class TestPanwIotJsonParser:
    JSON_CONTENT = """
    {"devices": [
        {"deviceid": "dev-001", "hostname": "sensor-01", "ip_address": "10.5.1.10",
         "mac_address": "AA:BB:CC:DD:EE:01", "category": "OT", "profile": "Temp Sensor",
         "vendor": "Emerson", "risk_score": "67", "zone": "OT Network"},
        {"deviceid": "dev-002", "hostname": "cam-roof", "ip_address": "203.0.113.5",
         "mac_address": "AA:BB:CC:DD:EE:02", "category": "Camera", "profile": "IP Camera",
         "vendor": "Axis", "risk_score": "30", "zone": "DMZ"},
        {"deviceid": "dev-001", "hostname": "sensor-01", "ip_address": "10.5.1.10",
         "mac_address": "AA:BB:CC:DD:EE:01", "category": "OT", "profile": "Temp Sensor",
         "vendor": "Emerson", "risk_score": "67", "zone": "OT Network"}
    ]}
    """

    def test_json_parse(self):
        parser = PanwIotParser()
        result = parser.parse(self.JSON_CONTENT, "json")
        assert len(result.assets) == 2  # deduped

    def test_json_ot_type(self):
        parser = PanwIotParser()
        result = parser.parse(self.JSON_CONTENT, "json")
        sensor = next(a for a in result.assets if a.raw_id == "dev-001")
        assert sensor.asset_type == NodeType.ot

    def test_json_public_ip_is_internet_facing(self):
        parser = PanwIotParser()
        result = parser.parse(self.JSON_CONTENT, "json")
        cam = next(a for a in result.assets if a.raw_id == "dev-002")
        assert cam.is_internet_facing is True

    def test_json_detect_score(self):
        score = PanwIotParser.detect(self.JSON_CONTENT, "json")
        assert score >= 0.5
