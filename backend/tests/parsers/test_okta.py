import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("okta", "users.csv")


@pytest.fixture
def result(content):
    return get_parser("okta").parse(content, "csv")


class TestOktaParser:
    def test_parses_expected_count(self, result):
        assert len(result.assets) == 4

    def test_no_errors(self, result):
        assert result.errors == []

    def test_identity_asset_type(self, result):
        for a in result.assets:
            assert a.asset_type == NodeType.identity

    def test_cloud_platform(self, result):
        for a in result.assets:
            assert a.platform == Platform.cloud

    def test_login_as_raw_id(self, result):
        raw_ids = {a.raw_id for a in result.assets}
        assert "alice@corp.com" in raw_ids

    def test_active_user_is_medium(self, result):
        alice = next(a for a in result.assets if a.raw_id == "alice@corp.com")
        assert alice.criticality == Severity.medium
        assert "MFA" in alice.technology_stack

    def test_no_mfa_tagged(self, result):
        bob = next(a for a in result.assets if a.raw_id == "bob@corp.com")
        assert "No MFA" in bob.technology_stack

    def test_suspended_is_high(self, result):
        charlie = next(a for a in result.assets if a.raw_id == "charlie@corp.com")
        assert charlie.criticality == Severity.high

    def test_deprovisioned_is_info(self, result):
        dana = next(a for a in result.assets if a.raw_id == "dana@corp.com")
        assert dana.criticality == Severity.info

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "okta"
