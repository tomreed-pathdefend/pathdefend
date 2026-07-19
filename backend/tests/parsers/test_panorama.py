import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import EdgeType, Severity
from .conftest import load_fixture


@pytest.fixture
def traffic():
    return load_fixture("panorama", "traffic.csv")


@pytest.fixture
def threat():
    return load_fixture("panorama", "threat.csv")


@pytest.fixture
def traffic_result(traffic):
    return get_parser("panorama").parse(traffic, "csv")


@pytest.fixture
def threat_result(threat):
    return get_parser("panorama").parse(threat, "csv")


class TestPanoramaTrafficParser:
    def test_produces_connections(self, traffic_result):
        assert len(traffic_result.connections) > 0

    def test_produces_no_alerts(self, traffic_result):
        assert traffic_result.alerts == []

    def test_no_fatal_errors(self, traffic_result):
        assert traffic_result.errors == []

    def test_denied_flows_excluded(self, traffic_result):
        # Row with action=deny (10.0.1.9 → 10.0.2.14) must not appear
        pairs = {(c.source_raw_id, c.target_raw_id) for c in traffic_result.connections}
        assert ("10.0.1.9", "10.0.2.14") not in pairs

    def test_deduplicates_repeated_flows(self, traffic_result):
        # 10.0.1.5 → 10.0.2.10 via ssh appears twice in fixture — only one connection
        ssh_conns = [
            c for c in traffic_result.connections
            if c.source_raw_id == "10.0.1.5" and c.target_raw_id == "10.0.2.10"
        ]
        assert len(ssh_conns) == 1

    def test_ssh_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.5" and c.target_raw_id == "10.0.2.10")
        assert c.edge_type == EdgeType.ssh

    def test_rdp_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.6")
        assert c.edge_type == EdgeType.rdp

    def test_smb_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.7")
        assert c.edge_type == EdgeType.smb

    def test_sql_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.8")
        assert c.edge_type == EdgeType.sql

    def test_http_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.0.1")
        assert c.edge_type == EdgeType.http

    def test_kerberos_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.10")
        assert c.edge_type == EdgeType.kerberos

    def test_ldap_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.11")
        assert c.edge_type == EdgeType.ldap

    def test_connections_are_directional(self, traffic_result):
        for c in traffic_result.connections:
            assert c.is_bidirectional is False

    def test_auto_detect(self, traffic):
        parser = auto_detect(traffic, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "panorama"


class TestPanoramaThreatParser:
    def test_produces_alerts(self, threat_result):
        assert len(threat_result.alerts) == 6

    def test_produces_no_connections(self, threat_result):
        assert threat_result.connections == []

    def test_no_errors(self, threat_result):
        assert threat_result.errors == []

    def test_victim_address_as_asset_id(self, threat_result):
        # Row 1: attacker=198.51.100.1, victim=10.0.1.5 → asset is the victim
        a = next(a for a in threat_result.alerts if a.raw_asset_id == "10.0.1.5")
        assert a.severity == Severity.critical
        assert a.category == "Apache Log4j RCE Attempt (CVE-2021-44228)"

    def test_brute_force_maps_to_t1110(self, threat_result):
        a = next(a for a in threat_result.alerts if a.raw_asset_id == "10.0.1.6")
        assert a.mitre_technique == "T1110"
        assert a.severity == Severity.high

    def test_c2_category_maps_to_t1071(self, threat_result):
        # Destination address used when victim is empty
        a = next(a for a in threat_result.alerts if a.raw_asset_id == "8.8.8.8")
        assert a.mitre_technique == "T1071"

    def test_scan_maps_to_t1046(self, threat_result):
        a = next(a for a in threat_result.alerts if a.raw_asset_id == "10.0.2.10")
        assert a.mitre_technique == "T1046"
        assert a.severity == Severity.medium

    def test_exfiltration_maps_to_t1041(self, threat_result):
        # No victim col → falls back to source address 10.0.1.8
        a = next(a for a in threat_result.alerts if a.raw_asset_id == "10.0.1.8")
        assert a.mitre_technique == "T1041"

    def test_technique_id_extracted_from_threat_name(self, threat_result):
        # "Suspicious Activity T1190" has T1190 in the name
        a = next(a for a in threat_result.alerts if a.raw_asset_id == "10.0.1.9")
        assert a.mitre_technique == "T1190"

    def test_auto_detect(self, threat):
        parser = auto_detect(threat, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "panorama"


class TestPanoramaAmbiguousInput:
    def test_unknown_log_type_returns_error(self):
        bad_csv = "col1,col2,col3\nval1,val2,val3"
        result = get_parser("panorama").parse(bad_csv, "csv")
        assert len(result.errors) == 1
        assert "Could not determine log type" in result.errors[0]

    def test_empty_content_returns_empty(self):
        result = get_parser("panorama").parse("", "csv")
        assert result.connections == []
        assert result.alerts == []
        assert result.errors == []
