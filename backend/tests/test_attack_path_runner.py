"""Unit tests for attack_path_runner dedup + entry_assets accumulation (W-005)."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from collections import defaultdict
from app.utils.attack_path_runner import ip_subnet


# ---------------------------------------------------------------------------
# Replicate the dedup + bucket accumulation logic under test
# ---------------------------------------------------------------------------

def _run_dedup(raw_candidates, nodes_map):
    """Minimal reproduction of the dedup loop from attack_path_runner.run_attack_paths."""
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    raw_candidates = sorted(raw_candidates, key=lambda p: sev_order.get(p["severity"], 0), reverse=True)

    seen_patterns: set = set()
    paths_out: list = []
    paths_keys: list = []
    bucket_assets = defaultdict(list)
    bucket_seen_ids = defaultdict(set)

    for candidate in raw_candidates:
        entry_snap = nodes_map.get(candidate["_first_nid"], {})
        entry_name = entry_snap.get("name", "").lower()
        is_svc = entry_snap.get("type", "") == "Identity" and (
            entry_name.startswith("svc.") or entry_name.startswith("svc-")
        )
        entry_bucket = ip_subnet(entry_snap.get("ip_address", "")) or ("svc" if is_svc else "staff")
        pattern_key = (
            entry_snap.get("type", ""),
            entry_snap.get("internet_facing", False),
            entry_bucket,
            candidate["_last_nid"],
        )
        entry_id = entry_snap.get("id", candidate["_first_nid"])
        if entry_id not in bucket_seen_ids[pattern_key]:
            bucket_seen_ids[pattern_key].add(entry_id)
            bucket_assets[pattern_key].append({
                "id": entry_id,
                "name": entry_snap.get("name", ""),
                "type": entry_snap.get("type", ""),
                "ip_address": entry_snap.get("ip_address"),
            })
        if pattern_key in seen_patterns:
            continue
        seen_patterns.add(pattern_key)
        paths_out.append({k: v for k, v in candidate.items() if k not in ("_first_nid", "_last_nid")})
        paths_keys.append(pattern_key)

    _MAX_ENTRY_ASSETS = 50
    for i, p in enumerate(paths_out):
        key = paths_keys[i]
        all_assets = sorted(bucket_assets[key], key=lambda a: a["name"])
        p["entry_assets"] = all_assets[:_MAX_ENTRY_ASSETS]
        p["total_entry_count"] = len(all_assets)
        p["entry_count"] = len(all_assets)

    return paths_out


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def _make_candidate(entry_nid, target_nid, severity="high"):
    return {
        "_first_nid": entry_nid,
        "_last_nid": target_nid,
        "severity": severity,
        "node_ids": [entry_nid, target_nid],
        "path_edges": [],
        "cves": [],
        "entry": "",
        "target": "",
    }


def test_entry_assets_populated_for_shared_bucket():
    """Two candidates sharing the same dedup bucket → survivor has both in entry_assets."""
    nodes_map = {
        "cb-001": {"id": "cb-001", "name": "Chromebook-Z", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.1"},
        "cb-002": {"id": "cb-002", "name": "Chromebook-A", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.2"},
        "srv-001": {"id": "srv-001", "name": "SIS-Server", "type": "Server", "internet_facing": False, "ip_address": "10.1.1.10"},
    }
    candidates = [
        _make_candidate("cb-001", "srv-001"),
        _make_candidate("cb-002", "srv-001"),
    ]
    paths = _run_dedup(candidates, nodes_map)

    assert len(paths) == 1, "Dedup should produce exactly one surviving path"
    p = paths[0]
    assert p["total_entry_count"] == 2
    assert p["entry_count"] == 2
    assert len(p["entry_assets"]) == 2


def test_entry_assets_sorted_alphabetically():
    """entry_assets must be sorted by name regardless of insertion order."""
    nodes_map = {
        "cb-001": {"id": "cb-001", "name": "Chromebook-Z", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.1"},
        "cb-002": {"id": "cb-002", "name": "Chromebook-A", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.2"},
        "srv-001": {"id": "srv-001", "name": "SIS-Server", "type": "Server", "internet_facing": False, "ip_address": "10.1.1.10"},
    }
    # cb-001 (Chromebook-Z) comes first in the candidate list
    candidates = [
        _make_candidate("cb-001", "srv-001"),
        _make_candidate("cb-002", "srv-001"),
    ]
    paths = _run_dedup(candidates, nodes_map)
    names = [a["name"] for a in paths[0]["entry_assets"]]
    assert names == sorted(names), f"entry_assets not sorted: {names}"
    assert names[0] == "Chromebook-A"
    assert names[1] == "Chromebook-Z"


def test_distinct_buckets_get_separate_entry_assets():
    """Candidates targeting different servers → separate paths, each with their own entry_assets."""
    nodes_map = {
        "cb-001": {"id": "cb-001", "name": "Chromebook-1", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.1"},
        "cb-002": {"id": "cb-002", "name": "Chromebook-2", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.2"},
        "srv-001": {"id": "srv-001", "name": "AD-Server", "type": "Server", "internet_facing": False, "ip_address": "10.1.1.10"},
        "srv-002": {"id": "srv-002", "name": "SIS-Server", "type": "Server", "internet_facing": False, "ip_address": "10.1.1.11"},
    }
    candidates = [
        _make_candidate("cb-001", "srv-001"),
        _make_candidate("cb-002", "srv-002"),
    ]
    paths = _run_dedup(candidates, nodes_map)
    assert len(paths) == 2
    for p in paths:
        assert p["total_entry_count"] == 1
        assert len(p["entry_assets"]) == 1


def test_entry_count_backward_compat_alias():
    """entry_count must equal total_entry_count (backward compatibility)."""
    nodes_map = {
        "cb-001": {"id": "cb-001", "name": "Chromebook-1", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.1"},
        "srv-001": {"id": "srv-001", "name": "SIS-Server", "type": "Server", "internet_facing": False, "ip_address": "10.1.1.10"},
    }
    candidates = [_make_candidate("cb-001", "srv-001")]
    paths = _run_dedup(candidates, nodes_map)
    p = paths[0]
    assert p["entry_count"] == p["total_entry_count"]


def test_no_duplicate_assets_in_same_bucket():
    """Same entry node appearing in multiple candidates → counted only once."""
    nodes_map = {
        "cb-001": {"id": "cb-001", "name": "Chromebook-1", "type": "Endpoint", "internet_facing": False, "ip_address": "10.1.2.1"},
        "srv-001": {"id": "srv-001", "name": "SIS-Server", "type": "Server", "internet_facing": False, "ip_address": "10.1.1.10"},
    }
    # Same entry node, same target — two candidates from different Cypher paths
    candidates = [
        _make_candidate("cb-001", "srv-001"),
        _make_candidate("cb-001", "srv-001"),
    ]
    paths = _run_dedup(candidates, nodes_map)
    assert len(paths) == 1
    assert paths[0]["total_entry_count"] == 1
    assert len(paths[0]["entry_assets"]) == 1
