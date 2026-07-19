import pytest
from app.parsers import get_parser, auto_detect
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("rapid7", "vulns.csv")


@pytest.fixture
def result(content):
    return get_parser("rapid7").parse(content, "csv")


class TestRapid7Parser:
    def test_skips_rows_without_cve(self, result):
        # Row with no CVE IDs should be skipped
        assert all(v.cve.startswith("CVE-") for v in result.vulns)

    def test_multi_cve_row_expands(self, result):
        log4shell = [v for v in result.vulns if v.cve in ("CVE-2021-44228", "CVE-2021-45046")]
        assert len(log4shell) == 2

    def test_hostname_preferred_over_ip(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-44228")
        assert v.raw_asset_id == "host-a.corp"

    def test_exploit_count_sets_high_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2021-44228")
        assert v.exploitability == 0.8

    def test_zero_exploit_count_default_exploitability(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2022-1234")
        assert v.exploitability == 0.25

    def test_ip_fallback_when_no_hostname(self, result):
        v = next(v for v in result.vulns if v.cve == "CVE-2022-1234")
        assert v.raw_asset_id == "10.0.1.7"

    def test_auto_detect(self, content):
        parser = auto_detect(content, "csv")
        assert parser is not None
        assert parser.PRODUCT_SLUG == "rapid7"
