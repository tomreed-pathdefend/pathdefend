import pytest
from app.parsers import get_parser, auto_detect
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("qualys", "scan.csv")


@pytest.fixture
def result(content):
    return get_parser("qualys").parse(content, "csv")


class TestQualysParser:
    def test_skips_rows_without_cve(self, result):
        # Row with "N/A" CVE ID should be skipped
        cves = [v.cve for v in result.vulns]
        assert "N/A" not in cves

    def test_multi_cve_row_expands(self, result):
        # Log4Shell row has two CVEs — should produce two CanonicalVuln records
        log4shell = [v for v in result.vulns if "CVE-2021-44228" in v.cve or "CVE-2021-45046" in v.cve]
        assert len(log4shell) == 2

    def test_dns_preferred_over_ip(self, result):
        # server1.corp has DNS — raw_asset_id should be DNS name
        asset_ids = [v.raw_asset_id for v in result.vulns]
        assert "server1.corp" in asset_ids
        assert "10.0.0.5" not in asset_ids

    def test_severity_5_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-44228")
        assert v.exploitability == 1.0
        assert v.cvss == 10.0

    def test_severity_3_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-3449")
        assert v.exploitability == 0.5

    def test_kev_keyword_detected(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2023-1234")
        assert v.is_kev is True

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "qualys"
