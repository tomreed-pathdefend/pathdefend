import pytest
from app.parsers import get_parser, auto_detect
from app.parsers.schema import NodeType, Platform, Severity
from .conftest import load_fixture


@pytest.fixture
def json_content():
    return load_fixture("prisma_cloud", "findings.json")


@pytest.fixture
def csv_content():
    return load_fixture("prisma_cloud", "findings.csv")


@pytest.fixture
def json_result(json_content):
    return get_parser("prisma_cloud").parse(json_content, "json")


@pytest.fixture
def csv_result(csv_content):
    return get_parser("prisma_cloud").parse(csv_content, "csv")


class TestPrismaCloudJSONParser:
    def test_deduplicates_by_resource_id(self, json_result):
        # i-0abc111 appears in P-001 and P-005 — should be one asset
        ids = [a.raw_id for a in json_result.assets]
        assert ids.count("arn:aws:ec2:us-east-1:123456789:instance/i-0abc111") == 1

    def test_total_unique_assets(self, json_result):
        # 4 unique resources: i-0abc111, s3 bucket, azure vm, rds db, gke cluster
        assert len(json_result.assets) == 5

    def test_no_errors(self, json_result):
        assert json_result.errors == []

    def test_severity_merged_upward(self, json_result):
        # i-0abc111 has HIGH (P-001) and LOW (P-005) — should be HIGH
        ec2 = next(a for a in json_result.assets if "i-0abc111" in a.raw_id)
        assert ec2.criticality == Severity.high

    def test_ec2_is_server(self, json_result):
        ec2 = next(a for a in json_result.assets if "i-0abc111" in a.raw_id)
        assert ec2.asset_type == NodeType.server
        assert ec2.platform == Platform.cloud

    def test_s3_is_application(self, json_result):
        s3 = next(a for a in json_result.assets if "sensitive-bucket" in a.raw_id)
        assert s3.asset_type == NodeType.application
        assert s3.criticality == Severity.critical

    def test_internet_facing_detected_from_policy_name(self, json_result):
        # P-001 "publicly accessible" and P-002 "publicly exposed" → internet facing
        ec2 = next(a for a in json_result.assets if "i-0abc111" in a.raw_id)
        assert ec2.is_internet_facing is True
        s3 = next(a for a in json_result.assets if "sensitive-bucket" in a.raw_id)
        assert s3.is_internet_facing is True

    def test_non_internet_facing_resource(self, json_result):
        rds = next(a for a in json_result.assets if "prod-db" in a.raw_id)
        assert rds.is_internet_facing is False

    def test_rds_is_database(self, json_result):
        rds = next(a for a in json_result.assets if "prod-db" in a.raw_id)
        assert rds.asset_type == NodeType.database

    def test_azure_vm_is_server(self, json_result):
        vm = next(a for a in json_result.assets if "vm-prod-01" in a.raw_id)
        assert vm.asset_type == NodeType.server
        assert "azure" in vm.technology_stack

    def test_gke_cluster_is_kubernetes(self, json_result):
        gke = next(a for a in json_result.assets if "prod-cluster" in a.raw_id)
        assert gke.asset_type == NodeType.kubernetes

    def test_cloud_type_in_tech_stack(self, json_result):
        ec2 = next(a for a in json_result.assets if "i-0abc111" in a.raw_id)
        assert "aws" in ec2.technology_stack

    def test_auto_detect_json(self, json_content):
        parser = auto_detect(json_content, "json")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "prisma_cloud"

    def test_invalid_json_returns_error(self):
        result = get_parser("prisma_cloud").parse("not json", "json")
        assert len(result.errors) == 1
        assert result.assets == []


class TestPrismaCloudCSVParser:
    def test_deduplicates_by_resource_id(self, csv_result):
        # i-0csv111 appears in C-001 and C-004
        ids = [a.raw_id for a in csv_result.assets]
        assert ids.count("arn:aws:ec2:us-east-1:123456789:instance/i-0csv111") == 1

    def test_total_unique_assets(self, csv_result):
        assert len(csv_result.assets) == 3

    def test_no_errors(self, csv_result):
        assert csv_result.errors == []

    def test_severity_merged_upward_csv(self, csv_result):
        # i-0csv111: HIGH (C-001) + HIGH (C-004) → HIGH
        ec2 = next(a for a in csv_result.assets if "i-0csv111" in a.raw_id)
        assert ec2.criticality == Severity.high

    def test_s3_critical(self, csv_result):
        s3 = next(a for a in csv_result.assets if "data-bucket" in a.raw_id)
        assert s3.criticality == Severity.critical
        assert s3.asset_type == NodeType.application

    def test_internet_facing_from_policy_name_csv(self, csv_result):
        s3 = next(a for a in csv_result.assets if "data-bucket" in a.raw_id)
        assert s3.is_internet_facing is True

    def test_azure_vm_csv(self, csv_result):
        vm = next(a for a in csv_result.assets if "vm-dev" in a.raw_id)
        assert vm.asset_type == NodeType.server
        assert vm.criticality == Severity.medium

    def test_auto_detect_csv(self, csv_content):
        parser = auto_detect(csv_content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "prisma_cloud"
