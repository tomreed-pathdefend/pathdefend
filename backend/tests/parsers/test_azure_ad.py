import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("azure_ad", "users.csv")


@pytest.fixture
def result(content):
    return get_parser("azure_ad").parse(content, "csv")


class TestAzureADParser:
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

    def test_upn_as_raw_id(self, result):
        raw_ids = {a.raw_id for a in result.assets}
        assert "alice@contoso.com" in raw_ids
        assert "vendor@external.com" in raw_ids

    def test_user_type_in_tech_stack(self, result):
        vendor = next(a for a in result.assets if a.raw_id == "vendor@external.com")
        assert "Guest" in vendor.technology_stack

    def test_disabled_user_is_info(self, result):
        old = next(a for a in result.assets if a.raw_id == "old@contoso.com")
        assert old.criticality == Severity.info

    def test_enabled_user_is_medium(self, result):
        alice = next(a for a in result.assets if a.raw_id == "alice@contoso.com")
        assert alice.criticality == Severity.medium

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "azure_ad"
