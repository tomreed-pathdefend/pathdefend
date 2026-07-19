"""Unit tests for K-12 attack path inference."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.utils.k12_inference import infer_k12_attack_paths as _infer_k12_attack_paths
from app.utils.k12_inference import risk_score_from_paths as _risk_score_from_paths

# ---------------------------------------------------------------------------
# Minimal CanonicalAsset stub — avoids importing the full local_stack schema
# ---------------------------------------------------------------------------
from types import SimpleNamespace


_asset_counter = 0


def _asset(asset_type_value: str, internet_facing: bool = False, raw_id: str = None):
    global _asset_counter
    _asset_counter += 1
    return SimpleNamespace(
        raw_id=raw_id or f"asset-{_asset_counter}",
        asset_type=SimpleNamespace(value=asset_type_value),
        is_internet_facing=internet_facing,
    )


def _asset_no_type(internet_facing: bool = False):
    global _asset_counter
    _asset_counter += 1
    return SimpleNamespace(
        raw_id=f"asset-{_asset_counter}",
        asset_type=None,
        is_internet_facing=internet_facing,
    )


# ---------------------------------------------------------------------------
# AP-K12-001: Staff Phishing → AD → FERPA Data Breach
# Requires: endpoint + server assets
# ---------------------------------------------------------------------------

def test_ap_k12_001_present():
    assets = [_asset("endpoint"), _asset("server")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-001" in ids


def test_ap_k12_001_missing_when_no_server():
    assets = [_asset("endpoint"), _asset("endpoint")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-001" not in ids


def test_ap_k12_001_missing_when_no_endpoint():
    assets = [_asset("server"), _asset("server")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-001" not in ids


# ---------------------------------------------------------------------------
# AP-K12-002: Vendor VPN → Ransomware (PowerSchool-style)
# Requires: internet-facing asset + server or database
# ---------------------------------------------------------------------------

def test_ap_k12_002_present_with_internet_facing_server():
    assets = [_asset("server", internet_facing=True)]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-002" in ids


def test_ap_k12_002_present_with_internet_facing_plus_database():
    assets = [_asset("endpoint", internet_facing=True), _asset("database")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-002" in ids


def test_ap_k12_002_absent_when_no_internet_facing():
    assets = [_asset("server"), _asset("database")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-002" not in ids


def test_ap_k12_002_absent_when_internet_facing_but_endpoint_only():
    assets = [_asset("endpoint", internet_facing=True)]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-002" not in ids


# ---------------------------------------------------------------------------
# AP-K12-003: Unpatched SIS → Direct Database Dump
# Requires: CVSS >= 7.0 CVE on a server or database asset specifically
# ---------------------------------------------------------------------------

def test_ap_k12_003_present_with_critical_cve_on_server():
    server = _asset("server", raw_id="sis-server")
    vuln_index = {"sis-server": (9.8, True)}
    paths = _infer_k12_attack_paths([server], vuln_index)
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" in ids


def test_ap_k12_003_present_with_critical_cve_on_database():
    db_asset = _asset("database", raw_id="ferpa-db")
    vuln_index = {"ferpa-db": (8.1, True)}
    paths = _infer_k12_attack_paths([db_asset], vuln_index)
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" in ids


def test_ap_k12_003_present_at_boundary_cvss_7():
    server = _asset("server", raw_id="dc01")
    vuln_index = {"dc01": (7.0, True)}
    paths = _infer_k12_attack_paths([server], vuln_index)
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" in ids


def test_ap_k12_003_absent_when_cvss_below_7():
    server = _asset("server", raw_id="dc01")
    vuln_index = {"dc01": (6.9, True)}
    paths = _infer_k12_attack_paths([server], vuln_index)
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" not in ids


def test_ap_k12_003_absent_when_no_cve_flag():
    server = _asset("server", raw_id="dc01")
    vuln_index = {"dc01": (9.8, False)}
    paths = _infer_k12_attack_paths([server], vuln_index)
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" not in ids


def test_ap_k12_003_absent_with_empty_vuln_index():
    assets = [_asset("server")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" not in ids


def test_ap_k12_003_absent_when_cve_only_on_endpoint():
    # CVE is on an endpoint, NOT a server — should not trigger AP-K12-003
    endpoint = _asset("endpoint", raw_id="laptop01")
    vuln_index = {"laptop01": (9.8, True)}
    paths = _infer_k12_attack_paths([endpoint], vuln_index)
    ids = [p["id"] for p in paths]
    assert "AP-K12-003" not in ids


# ---------------------------------------------------------------------------
# AP-K12-004: Student Device → Administrative Network Pivot
# W-007 alignment: condition uses chromebook type (student device indicator),
# NOT internet_facing. Graph-time Pattern 2 fires for NOT internet_facing.
# Chromebook type distinguishes student devices from staff managed endpoints.
# ---------------------------------------------------------------------------

def test_ap_k12_004_present():
    # Chromebook (student device) + internal server = student VLAN pivot risk
    assets = [_asset("chromebook"), _asset("server")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-004" in ids


def test_ap_k12_004_absent_without_server():
    assets = [_asset("chromebook")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-004" not in ids


def test_ap_k12_004_absent_without_chromebook():
    # Endpoint + server but no chromebook — AP-K12-001 fires but not AP-K12-004
    assets = [_asset("endpoint"), _asset("server")]
    paths = _infer_k12_attack_paths(assets, {})
    ids = [p["id"] for p in paths]
    assert "AP-K12-004" not in ids
    assert "AP-K12-001" in ids  # AP-K12-001 still fires (phishing path needs only endpoint+server)


# ---------------------------------------------------------------------------
# Full K-12 district scenario: Defender + Tenable upload
# Should produce all 4 paths
# ---------------------------------------------------------------------------

def test_full_k12_district_all_paths():
    sis_server = _asset("server", internet_facing=True, raw_id="sis-server")
    assets = [
        _asset("endpoint"),       # staff laptops
        _asset("chromebook"),     # student Chromebooks (triggers AP-K12-004)
        sis_server,               # SIS server (internet-facing)
        _asset("database"),       # FERPA DB
    ]
    vuln_index = {
        "sis-server": (9.1, True),   # critical unpatched CVE on SIS server
    }
    paths = _infer_k12_attack_paths(assets, vuln_index)
    ids = {p["id"] for p in paths}
    # AP-K12-001: endpoint + server
    # AP-K12-002: internet_facing + server
    # AP-K12-003: CVSS≥7 CVE on server
    # AP-K12-004: chromebook + server
    assert {"AP-K12-001", "AP-K12-002", "AP-K12-003", "AP-K12-004"}.issubset(ids)


# ---------------------------------------------------------------------------
# Assets with no type (None) should not crash
# ---------------------------------------------------------------------------

def test_no_asset_type_does_not_crash():
    assets = [_asset_no_type(internet_facing=True), _asset_no_type()]
    paths = _infer_k12_attack_paths(assets, {})
    assert isinstance(paths, list)


# ---------------------------------------------------------------------------
# _risk_score_from_paths
# ---------------------------------------------------------------------------

def test_risk_score_empty():
    assert _risk_score_from_paths([]) == 2.0


def test_risk_score_single_critical():
    paths = [{"severity": "critical"}]
    score = _risk_score_from_paths(paths)
    # 2.5 + 1.0 = 3.5
    assert score == 3.5


def test_risk_score_three_critical_one_high():
    paths = [
        {"severity": "critical"},
        {"severity": "critical"},
        {"severity": "critical"},
        {"severity": "high"},
    ]
    score = _risk_score_from_paths(paths)
    # 3*2.5 + 1*1.5 + 1.0 = 10.0 (capped)
    assert score == 10.0


def test_risk_score_capped_at_10():
    paths = [{"severity": "critical"}] * 10
    assert _risk_score_from_paths(paths) == 10.0


def test_risk_score_all_four_k12_paths():
    paths = [
        {"severity": "critical"},
        {"severity": "critical"},
        {"severity": "critical"},
        {"severity": "high"},
    ]
    score = _risk_score_from_paths(paths)
    assert score == 10.0


def test_path_structure_has_required_keys():
    assets = [_asset("endpoint"), _asset("server")]
    paths = _infer_k12_attack_paths(assets, {})
    for p in paths:
        assert "id" in p
        assert "name" in p
        assert "severity" in p
        assert "techniques" in p
        assert isinstance(p["techniques"], list)
        assert len(p["techniques"]) > 0
