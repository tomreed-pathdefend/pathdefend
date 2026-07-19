import pytest
from app.parsers import get_parser, auto_detect
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("defender_vuln", "vulns.csv")


@pytest.fixture
def result(content):
    return get_parser("defender_vuln").parse(content, "csv")


class TestDefenderVulnParser:
    def test_skips_non_cve_rows(self, result):
        # "NOT-A-CVE" row should be skipped
        assert all(v.cve.startswith("CVE-") for v in result.vulns)
        assert len(result.vulns) == 3

    def test_critical_severity_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-44228")
        assert v.exploitability == 1.0
        assert v.cvss == 10.0
        assert v.raw_asset_id == "dv-001"

    def test_high_severity_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2022-30190")
        assert v.exploitability == 0.8
        assert v.raw_asset_id == "dv-002"

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "defender_vuln"
