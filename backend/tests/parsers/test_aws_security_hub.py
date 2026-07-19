import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Severity
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("aws_security_hub", "findings.json")


@pytest.fixture
def result(content):
    return get_parser("aws_security_hub").parse(content, "json")


class TestAwsSecurityHubParser:
    def test_parses_expected_row_count(self, result):
        assert len(result.assets) == 3

    def test_no_errors(self, result):
        assert result.errors == []

    def test_ec2_instance_is_server(self, result):
        a = next(a for a in result.assets if "i-0abc123" in a.raw_id)
        assert a.asset_type == NodeType.server
        assert a.criticality == Severity.high
        assert "GuardDuty" in a.technology_stack

    def test_s3_bucket_is_application(self, result):
        a = next(a for a in result.assets if "my-bucket" in a.raw_id)
        assert a.asset_type == NodeType.application
        assert a.criticality == Severity.critical

    def test_rds_is_database(self, result):
        a = next(a for a in result.assets if "mydb" in a.raw_id)
        assert a.asset_type == NodeType.database
        # FAILED compliance on medium should bump to high
        assert a.criticality == Severity.high

    def test_auto_detect(self, content):
        parser = auto_detect(content, "json")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "aws_security_hub"

    def test_invalid_json_returns_error(self):
        result = get_parser("aws_security_hub").parse("not json", "json")
        assert len(result.errors) == 1
        assert result.assets == []
