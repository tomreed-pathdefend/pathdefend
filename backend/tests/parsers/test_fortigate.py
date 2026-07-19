import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import EdgeType, Severity
from .conftest import load_fixture


@pytest.fixture
def traffic():
    return load_fixture("fortigate", "traffic.csv")


@pytest.fixture
def utm():
    return load_fixture("fortigate", "utm.csv")


@pytest.fixture
def traffic_result(traffic):
    return get_parser("fortigate").parse(traffic, "csv")


@pytest.fixture
def utm_result(utm):
    return get_parser("fortigate").parse(utm, "csv")


class TestFortiGateTrafficParser:
    def test_produces_connections(self, traffic_result):
        assert len(traffic_result.connections) > 0

    def test_produces_no_alerts(self, traffic_result):
        assert traffic_result.alerts == []

    def test_no_errors(self, traffic_result):
        assert traffic_result.errors == []

    def test_denied_flows_excluded(self, traffic_result):
        pairs = {(c.source_raw_id, c.target_raw_id) for c in traffic_result.connections}
        assert ("10.0.1.9", "10.0.2.14") not in pairs

    def test_deduplicates_repeated_flows(self, traffic_result):
        ssh = [
            c for c in traffic_result.connections
            if c.source_raw_id == "10.0.1.5" and c.target_raw_id == "10.0.2.10"
        ]
        assert len(ssh) == 1

    def test_ssh_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections
                 if c.source_raw_id == "10.0.1.5" and c.target_raw_id == "10.0.2.10")
        assert c.edge_type == EdgeType.ssh

    def test_rdp_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections if c.source_raw_id == "10.0.1.6")
        assert c.edge_type == EdgeType.rdp

    def test_smb_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections if c.source_raw_id == "10.0.1.7")
        assert c.edge_type == EdgeType.smb

    def test_sql_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections if c.source_raw_id == "10.0.1.8")
        assert c.edge_type == EdgeType.sql

    def test_http_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections if c.source_raw_id == "10.0.0.1")
        assert c.edge_type == EdgeType.http

    def test_kerberos_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections if c.source_raw_id == "10.0.1.10")
        assert c.edge_type == EdgeType.kerberos

    def test_ldap_edge_type(self, traffic_result):
        c = next(c for c in traffic_result.connections if c.source_raw_id == "10.0.1.11")
        assert c.edge_type == EdgeType.ldap

    def test_connections_are_directional(self, traffic_result):
        for c in traffic_result.connections:
            assert c.is_bidirectional is False

    def test_auto_detect(self, traffic):
        parser = auto_detect(traffic, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "fortigate"


class TestFortiGateUTMParser:
    def test_produces_alerts(self, utm_result):
        assert len(utm_result.alerts) == 6

    def test_produces_no_connections(self, utm_result):
        assert utm_result.connections == []

    def test_no_errors(self, utm_result):
        assert utm_result.errors == []

    def test_dstip_as_victim(self, utm_result):
        # Row 1: src=198.51.100.1, dst=10.0.1.5 → victim is dst
        a = next(a for a in utm_result.alerts if a.raw_asset_id == "10.0.1.5")
        assert a.severity == Severity.critical
        assert "Log4j" in a.category

    def test_brute_force_maps_to_t1110(self, utm_result):
        a = next(a for a in utm_result.alerts if a.raw_asset_id == "10.0.1.6")
        assert a.mitre_technique == "T1110"
        assert a.severity == Severity.high

    def test_botnet_c2_maps_to_t1071(self, utm_result):
        # src=10.0.1.7 beaconing outbound — dstip is 8.8.8.8 (external)
        # victim inferred as dstip but the attacking host is src
        a = next(a for a in utm_result.alerts if a.raw_asset_id == "8.8.8.8")
        assert a.mitre_technique == "T1071"

    def test_scan_maps_to_t1046(self, utm_result):
        a = next(a for a in utm_result.alerts if a.raw_asset_id == "10.0.2.10")
        assert a.mitre_technique == "T1046"
        assert a.severity == Severity.medium

    def test_exfiltration_maps_to_t1041(self, utm_result):
        # src=10.0.1.8 exfiltrating to 203.0.113.5 — dstip used as asset
        a = next(a for a in utm_result.alerts if a.raw_asset_id == "203.0.113.5")
        assert a.mitre_technique == "T1041"

    def test_technique_extracted_from_attack_name(self, utm_result):
        # "Buffer.Overflow.T1203.Attempt" contains T1203
        a = next(a for a in utm_result.alerts if a.raw_asset_id == "10.0.1.9")
        assert a.mitre_technique == "T1203"

    def test_auto_detect(self, utm):
        parser = auto_detect(utm, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "fortigate"


class TestFortiGateAmbiguousInput:
    def test_unknown_log_type_returns_error(self):
        bad_csv = "col1,col2,col3\nval1,val2,val3"
        result = get_parser("fortigate").parse(bad_csv, "csv")
        assert len(result.errors) == 1
        assert "Could not determine log type" in result.errors[0]

    def test_empty_content_returns_empty(self):
        result = get_parser("fortigate").parse("", "csv")
        assert result.connections == []
        assert result.alerts == []
        assert result.errors == []
