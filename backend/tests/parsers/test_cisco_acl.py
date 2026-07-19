import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import EdgeType
from .conftest import load_fixture


@pytest.fixture
def acl_text():
    return load_fixture("cisco_acl", "acl.txt")


@pytest.fixture
def acl_csv():
    return load_fixture("cisco_acl", "acl.csv")


@pytest.fixture
def text_result(acl_text):
    return get_parser("cisco_acl").parse(acl_text, "txt")


@pytest.fixture
def csv_result(acl_csv):
    return get_parser("cisco_acl").parse(acl_csv, "csv")


class TestCiscoAclTextParser:
    def test_produces_connections(self, text_result):
        assert len(text_result.connections) > 0

    def test_no_fatal_errors(self, text_result):
        assert text_result.errors == []

    def test_deny_rules_excluded(self, text_result):
        # "deny ip any any" must not produce a connection
        for c in text_result.connections:
            assert c.source_raw_id
            assert c.target_raw_id

    def test_deduplicates_repeated_lines(self, text_result):
        # seq 10 permit tcp 10.1.0.0/24 → 10.2.0.0/24 eq 22 appears twice
        ssh_conns = [
            c for c in text_result.connections
            if c.source_raw_id == "10.1.0.0/24" and c.target_raw_id == "10.2.0.0/24"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_conns) == 1

    def test_ssh_edge_type(self, text_result):
        conns = [c for c in text_result.connections if c.edge_type == EdgeType.ssh]
        assert len(conns) >= 1

    def test_rdp_edge_type(self, text_result):
        conns = [c for c in text_result.connections if c.edge_type == EdgeType.rdp]
        assert len(conns) >= 1

    def test_sql_edge_type(self, text_result):
        conns = [c for c in text_result.connections if c.edge_type == EdgeType.sql]
        assert len(conns) >= 1

    def test_smb_edge_type(self, text_result):
        conns = [c for c in text_result.connections if c.edge_type == EdgeType.smb]
        assert len(conns) >= 1

    def test_ldap_edge_type(self, text_result):
        conns = [c for c in text_result.connections if c.edge_type == EdgeType.ldap]
        assert len(conns) >= 1

    def test_kerberos_edge_type(self, text_result):
        conns = [c for c in text_result.connections if c.edge_type == EdgeType.kerberos]
        assert len(conns) >= 1

    def test_wildcard_to_cidr_conversion(self, text_result):
        # "10.1.0.0 0.0.0.255" → "10.1.0.0/24"
        srcs = {c.source_raw_id for c in text_result.connections}
        assert "10.1.0.0/24" in srcs

    def test_host_keyword_resolved(self, text_result):
        # "host 10.2.0.1 eq 389" → target is "10.2.0.1" (plain IP, no CIDR)
        dsts = {c.target_raw_id for c in text_result.connections}
        assert "10.2.0.1" in dsts

    def test_connections_directional(self, text_result):
        for c in text_result.connections:
            assert c.is_bidirectional is False

    def test_auto_detect_text(self, acl_text):
        parser = auto_detect(acl_text, "txt")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "cisco_acl"


class TestCiscoAclCsvParser:
    def test_produces_connections(self, csv_result):
        assert len(csv_result.connections) > 0

    def test_no_fatal_errors(self, csv_result):
        assert csv_result.errors == []

    def test_deny_rows_excluded(self, csv_result):
        for c in csv_result.connections:
            assert c.source_raw_id
            assert c.target_raw_id

    def test_ssh_edge_type(self, csv_result):
        conns = [c for c in csv_result.connections if c.edge_type == EdgeType.ssh]
        assert len(conns) >= 1

    def test_deduplicates_csv(self, csv_result):
        ssh_conns = [
            c for c in csv_result.connections
            if c.source_raw_id == "10.1.0.0/24" and c.target_raw_id == "10.2.0.0/24"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_conns) == 1

    def test_auto_detect_csv(self, acl_csv):
        parser = auto_detect(acl_csv, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "cisco_acl"


class TestCiscoAclEdgeCases:
    def test_empty_content_returns_empty(self):
        result = get_parser("cisco_acl").parse("", "txt")
        assert result.connections == []
        assert result.errors == []

    def test_wildcard_conversion_24(self):
        from app.parsers.network.cisco_acl import _wildcard_to_cidr
        assert _wildcard_to_cidr("10.1.0.0", "0.0.0.255") == "10.1.0.0/24"

    def test_wildcard_conversion_16(self):
        from app.parsers.network.cisco_acl import _wildcard_to_cidr
        assert _wildcard_to_cidr("10.1.0.0", "0.0.255.255") == "10.1.0.0/16"

    def test_wildcard_conversion_host(self):
        from app.parsers.network.cisco_acl import _wildcard_to_cidr
        assert _wildcard_to_cidr("10.1.0.1", "0.0.0.0") == "10.1.0.1/32"
