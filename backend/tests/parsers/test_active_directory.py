import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def computers():
    return load_fixture("active_directory", "computers.csv")


@pytest.fixture
def users():
    return load_fixture("active_directory", "users.csv")


class TestActiveDirectoryComputerParser:
    def test_parses_expected_count(self, computers):
        result = get_parser("active_directory").parse(computers, "csv")
        assert len(result.assets) == 4

    def test_no_errors(self, computers):
        result = get_parser("active_directory").parse(computers, "csv")
        assert result.errors == []

    def test_server_type_from_os(self, computers):
        result = get_parser("active_directory").parse(computers, "csv")
        dc = next(a for a in result.assets if a.raw_id == "dc01.corp.local")
        assert dc.asset_type == NodeType.server
        assert dc.platform == Platform.windows

    def test_endpoint_type_from_os(self, computers):
        result = get_parser("active_directory").parse(computers, "csv")
        laptop = next(a for a in result.assets if a.raw_id == "laptop-alice.corp.local")
        assert laptop.asset_type == NodeType.endpoint

    def test_disabled_computer_is_info(self, computers):
        result = get_parser("active_directory").parse(computers, "csv")
        old = next(a for a in result.assets if a.raw_id == "old-server.corp.local")
        assert old.criticality == Severity.info

    def test_stale_computer_is_low(self, computers):
        result = get_parser("active_directory").parse(computers, "csv")
        stale = next(a for a in result.assets if a.raw_id == "stale-host.corp.local")
        assert stale.criticality == Severity.low

    def test_auto_detect_computers(self, computers):
        parser = auto_detect(computers, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "active_directory"


class TestActiveDirectoryUserParser:
    def test_parses_expected_count(self, users):
        result = get_parser("active_directory").parse(users, "csv")
        assert len(result.assets) == 4

    def test_identity_asset_type(self, users):
        result = get_parser("active_directory").parse(users, "csv")
        alice = next(a for a in result.assets if a.raw_id == "alice")
        assert alice.asset_type == NodeType.identity

    def test_group_membership_in_tech_stack(self, users):
        result = get_parser("active_directory").parse(users, "csv")
        alice = next(a for a in result.assets if a.raw_id == "alice")
        assert "Domain Admins" in alice.technology_stack
        assert "Finance" in alice.technology_stack

    def test_disabled_user_is_info(self, users):
        result = get_parser("active_directory").parse(users, "csv")
        disabled = next(a for a in result.assets if a.raw_id == "disabled-user")
        assert disabled.criticality == Severity.info

    def test_auto_detect_users(self, users):
        parser = auto_detect(users, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "active_directory"
