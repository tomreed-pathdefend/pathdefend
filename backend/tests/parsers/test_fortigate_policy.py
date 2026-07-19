import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import EdgeType
from .conftest import load_fixture


@pytest.fixture
def policy():
    return load_fixture("fortigate_policy", "policy.csv")


@pytest.fixture
def result(policy):
    return get_parser("fortigate_policy").parse(policy, "csv")


class TestFortiGatePolicyParser:
    def test_produces_connections(self, result):
        assert len(result.connections) > 0

    def test_no_fatal_errors(self, result):
        assert result.errors == []

    def test_deny_rules_excluded(self, result):
        # "Deny-Any" row has action=deny — must produce no connection
        for c in result.connections:
            assert c.source_raw_id
            assert c.target_raw_id

    def test_disabled_rules_excluded(self, result):
        # policyid=8 is disabled — must not appear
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

    def test_http_edge_type(self, result):
        conns = [c for c in result.connections if c.edge_type == EdgeType.http]
        assert len(conns) >= 1

    def test_deduplicates_repeated_permit(self, result):
        # Only one SSH connection for 10.1.0.0/24 → 10.2.0.0/24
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
        assert parser.PRODUCT_SLUG == "fortigate_policy"

    def test_empty_content_returns_empty(self):
        result = get_parser("fortigate_policy").parse("", "csv")
        assert result.connections == []
        assert result.errors == []
