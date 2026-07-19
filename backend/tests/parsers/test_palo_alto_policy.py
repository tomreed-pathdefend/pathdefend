import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import EdgeType
from .conftest import load_fixture


@pytest.fixture
def policy():
    return load_fixture("palo_alto_policy", "policy.csv")


@pytest.fixture
def result(policy):
    return get_parser("palo_alto_policy").parse(policy, "csv")


class TestPaloAltoPolicyParser:
    def test_produces_connections(self, result):
        assert len(result.connections) > 0

    def test_no_fatal_errors(self, result):
        assert result.errors == []

    def test_deny_rules_excluded(self, result):
        # "Deny-All-Outbound" row must not produce a connection
        assert len(result.connections) > 0
        # any→any deny row would produce (None, None) which is skipped
        # Verify no connection has empty source or target
        for c in result.connections:
            assert c.source_raw_id
            assert c.target_raw_id

    def test_disabled_rules_excluded(self, result):
        # Disabled-Rule (10.3.0.0/24 → 10.4.0.0/24) must be absent
        pairs = {(c.source_raw_id, c.target_raw_id) for c in result.connections}
        assert ("10.3.0.0/24", "10.4.0.0/24") not in pairs

    def test_ssh_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.ssh]
        assert len(conns) >= 1

    def test_rdp_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.rdp]
        assert len(conns) >= 1

    def test_https_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.https]
        assert len(conns) >= 1

    def test_sql_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.sql]
        assert len(conns) >= 1

    def test_smb_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.smb]
        assert len(conns) >= 1

    def test_ldap_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.ldap]
        assert len(conns) >= 1

    def test_kerberos_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.kerberos]
        assert len(conns) >= 1

    def test_explicit_tcp_port_maps_to_ssh(self, result):
        # "tcp/22" service override row: 10.1.0.5 → 10.2.0.6
        c = next(
            (c for c in result.connections
             if c.source_raw_id == "10.1.0.5" and c.target_raw_id == "10.2.0.6"),
            None,
        )
        assert c is not None
        assert c.edge_type == EdgeType.ssh

    def test_deduplicates_repeated_permit(self, result):
        # SSH from 10.1.0.0/24 → 10.2.0.0/24 appears via app and via tcp/22;
        # dedup key includes edge_type so at most one per (src, dst, edge)
        ssh_conns = [
            c for c in result.connections
            if c.source_raw_id == "10.1.0.0/24" and c.target_raw_id == "10.2.0.0/24"
            and c.edge_type == EdgeType.ssh
        ]
        assert len(ssh_conns) == 1

    def test_connections_directional(self, result):
        for c in result.connections:
            assert c.is_bidirectional is False

    def test_auto_detect(self, policy):
        parser = auto_detect(policy, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "palo_alto_policy"

    def test_empty_content_returns_empty(self):
        result = get_parser("palo_alto_policy").parse("", "csv")
        assert result.connections == []
        assert result.errors == []
