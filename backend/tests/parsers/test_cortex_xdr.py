import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def endpoints():
    return load_fixture("cortex_xdr", "endpoints.csv")


@pytest.fixture
def alerts():
    return load_fixture("cortex_xdr", "alerts.csv")


@pytest.fixture
def incidents():
    return load_fixture("cortex_xdr", "incidents.csv")


class TestCortexXDREndpointParser:
    def test_parses_expected_count(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        assert len(result.assets) == 5

    def test_no_errors(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        assert result.errors == []

    def test_windows_workstation(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        a = next(a for a in result.assets if a.raw_id == "xdr-001")
        assert a.platform == Platform.windows
        assert a.asset_type == NodeType.endpoint
        assert a.os_version == "Windows 10 21H2"
        assert a.is_internet_facing is False
        assert "Finance" in a.technology_stack
        assert "CORP.LOCAL" in a.technology_stack
        assert a.criticality == Severity.medium

    def test_linux_server_internet_facing(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        a = next(a for a in result.assets if a.raw_id == "xdr-002")
        assert a.platform == Platform.linux
        assert a.asset_type == NodeType.server
        assert a.is_internet_facing is True
        assert "DMZ" in a.technology_stack

    def test_isolated_endpoint_is_critical(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        a = next(a for a in result.assets if a.raw_id == "xdr-003")
        assert a.criticality == Severity.critical

    def test_macos_laptop(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        a = next(a for a in result.assets if a.raw_id == "xdr-004")
        assert a.platform == Platform.macos
        assert a.asset_type == NodeType.endpoint

    def test_lost_status_is_high(self, endpoints):
        result = get_parser("cortex_xdr").parse(endpoints, "csv")
        a = next(a for a in result.assets if a.raw_id == "xdr-005")
        assert a.criticality == Severity.high

    def test_auto_detect(self, endpoints):
        parser = auto_detect(endpoints, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "cortex_xdr"

    def test_detect_score(self, endpoints):
        from app.parsers.assets.cortex_xdr import CortexXDRParser
        score = CortexXDRParser.detect(endpoints, "csv")
        assert score >= 0.7


class TestCortexXDRAlertsParser:
    def test_parses_alerts_count(self, alerts):
        result = get_parser("cortex_xdr_alerts").parse(alerts, "csv")
        assert len(result.alerts) == 5

    def test_no_errors(self, alerts):
        result = get_parser("cortex_xdr_alerts").parse(alerts, "csv")
        assert result.errors == []

    def test_mitre_technique_mapped(self, alerts):
        result = get_parser("cortex_xdr_alerts").parse(alerts, "csv")
        a = next(a for a in result.alerts if a.raw_asset_id == "xdr-001")
        assert a.mitre_technique == "T1003"
        assert a.category == "TA0006"
        assert a.severity == Severity.high

    def test_subtechnique_preserved(self, alerts):
        result = get_parser("cortex_xdr_alerts").parse(alerts, "csv")
        a = next(a for a in result.alerts if a.raw_asset_id == "xdr-002")
        assert a.mitre_technique == "T1059.004"
        assert a.severity == Severity.critical

    def test_endpoint_name_fallback_when_no_id(self, alerts):
        result = get_parser("cortex_xdr_alerts").parse(alerts, "csv")
        a = next(a for a in result.alerts if a.raw_asset_id == "WIN-NO-ID")
        assert a.mitre_technique == "T1057"

    def test_empty_technique_falls_back_to_t0000(self, alerts):
        result = get_parser("cortex_xdr_alerts").parse(alerts, "csv")
        a = next(a for a in result.alerts if a.raw_asset_id == "xdr-005")
        assert a.mitre_technique == "T0000"

    def test_auto_detect_alerts(self, alerts):
        parser = auto_detect(alerts, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "cortex_xdr_alerts"


class TestCortexXDRIncidentsParser:
    def test_multi_host_incident_expands(self, incidents):
        result = get_parser("cortex_xdr_alerts").parse(incidents, "csv")
        # inc-001 has 2 hosts → 2 alerts; inc-002 has 1; inc-003 has 0 → uses incident_id
        assert len(result.alerts) == 4

    def test_no_errors(self, incidents):
        result = get_parser("cortex_xdr_alerts").parse(incidents, "csv")
        assert result.errors == []

    def test_multi_host_shares_technique(self, incidents):
        result = get_parser("cortex_xdr_alerts").parse(incidents, "csv")
        host_alerts = [a for a in result.alerts if a.raw_asset_id in ("xdr-001", "xdr-003")]
        assert len(host_alerts) == 2
        for a in host_alerts:
            assert a.mitre_technique == "T1003"
            assert a.severity == Severity.high

    def test_no_hosts_uses_incident_id(self, incidents):
        result = get_parser("cortex_xdr_alerts").parse(incidents, "csv")
        a = next(a for a in result.alerts if a.raw_asset_id == "inc-003")
        assert a.severity == Severity.medium

    def test_incident_name_as_category(self, incidents):
        result = get_parser("cortex_xdr_alerts").parse(incidents, "csv")
        a = next(a for a in result.alerts if a.raw_asset_id == "xdr-002")
        assert a.category == "Web Server Compromise"
