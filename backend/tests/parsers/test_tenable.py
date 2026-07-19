import pytest
from app.parsers import get_parser, auto_detect
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("tenable", "vulns.csv")


@pytest.fixture
def result(content):
    return get_parser("tenable").parse(content, "csv")


class TestTenableParser:
    def test_skips_rows_without_cve(self, result):
        # Plugin 19506 (scan info) has no CVE
        assert len(result.vulns) == 4  # 4 CVE-bearing rows (log4shell=2, openssl=1, bluekeep=1)

    def test_multi_cve_row_expands(self, result):
        log4shell = [v for v in result.vulns if v.cve in ("CVE-2021-44228", "CVE-2021-45046")]
        assert len(log4shell) == 2

    def test_v3_cvss_preferred(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-3449")
        assert v.cvss == 7.5  # v3 score

    def test_kev_keyword_in_plugin_output(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-44228")
        assert v.is_kev is True

    def test_critical_risk_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2019-0708")
        assert v.exploitability == 1.0

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "tenable"
