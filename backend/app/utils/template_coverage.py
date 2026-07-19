"""
Template coverage — maps tenant parser history to enabled attack path templates.

Core architectural rule (see docs/attack-path-templates.md):
  A template is only shown to a tenant when the parsers that produce its
  required data have been uploaded.

Public API
----------
get_tenant_coverage(db, tenant_id, current_slug=None) -> set[str]
    Derive the set of output type tags from this tenant's scan history.
    current_slug: if provided, adds the current upload's parser before querying DB
    (so a first-time upload immediately unlocks the templates it satisfies).

get_enabled_cypher_variants(coverage) -> set[int]
    Return Cypher variant numbers whose data requirements are satisfied.
    Used to filter run_attack_paths() enabled_variants.

get_template_coverage(coverage) -> dict
    Return {"enabled": [...], "locked": [...]} for the API response.
    locked entries include "missing" output types and "unlock_with" parser hints.

load_config() -> dict
    Load and cache template_requirements.yaml. Thread-safe via module-level cache.
"""
from __future__ import annotations

import functools
import pathlib
import yaml


# ── Config loading ─────────────────────────────────────────────────────────────

_CONFIG_PATH = pathlib.Path(__file__).parent.parent / "config" / "template_requirements.yaml"


@functools.lru_cache(maxsize=1)
def load_config() -> dict:
    """Load template_requirements.yaml once; cached for the process lifetime.

    To reload during development: call load_config.cache_clear() then load_config().
    """
    with open(_CONFIG_PATH, "r") as f:
        return yaml.safe_load(f)


# ── Coverage derivation ────────────────────────────────────────────────────────

def get_tenant_coverage(db, tenant_id: str, current_slug: str | None = None) -> set[str]:
    """Return the set of output type tags produced by this tenant's uploaded parsers.

    Derives coverage from Scan.config["parser"] for all completed scans.
    current_slug is added before the DB query so an in-progress upload immediately
    unlocks the templates it satisfies (first-upload UX).

    Returns an empty set if db is None (fallback — all variants enabled).
    """
    if db is None:
        return set()  # caller treats empty set as "unknown" → all variants enabled

    from app.models.scan import Scan, ScanStatus

    scans = (
        db.query(Scan.config)
        .filter(Scan.tenant_id == tenant_id, Scan.status == ScanStatus.completed)
        .all()
    )
    slugs: set[str] = set()
    for (config,) in scans:
        if config and isinstance(config, dict):
            slug = config.get("parser")
            if slug:
                slugs.add(slug)

    if current_slug:
        slugs.add(current_slug)

    config = load_config()
    parser_outputs: dict[str, list[str]] = config.get("parser_outputs", {})

    coverage: set[str] = set()
    for slug in slugs:
        coverage.update(parser_outputs.get(slug, []))

    return coverage


# ── Requirement satisfaction helpers ──────────────────────────────────────────

def _satisfied(requires_any: list[list[str]], coverage: set[str]) -> bool:
    """True if ANY group in requires_any has all its types present in coverage."""
    return any(all(t in coverage for t in group) for group in requires_any)


def _best_missing(requires_any: list[list[str]], coverage: set[str]) -> set[str]:
    """Return the smallest set of types missing from the closest-to-satisfied group."""
    return min(
        ({t for t in group if t not in coverage} for group in requires_any),
        key=len,
    )


def _parsers_for_types(missing_types: set[str], config: dict) -> list[str]:
    """Return slugs of parsers that produce at least one of the missing output types.

    Excludes parsers that produce no output (empty list) and future parsers
    (commented out in yaml — they won't appear in parser_outputs keys).
    """
    parser_outputs: dict[str, list[str]] = config.get("parser_outputs", {})
    return sorted(
        slug for slug, outputs in parser_outputs.items()
        if outputs and any(t in missing_types for t in outputs)
    )


# ── Public: cypher variant filtering ──────────────────────────────────────────

def get_enabled_cypher_variants(coverage: set[str]) -> set[int]:
    """Return the set of Cypher variant integers whose data requirements are met.

    When coverage is empty (db=None fallback), returns all variants — preserving
    the previous behaviour of running everything.
    """
    if not coverage:
        return {1, 2, 3, 4, 5, 6, 7, 8, 9}  # no coverage info → run all

    config = load_config()
    variant_reqs: dict[str, dict] = config.get("cypher_variants", {})
    enabled: set[int] = set()
    for variant_str, req in variant_reqs.items():
        if _satisfied(req.get("requires_any", []), coverage):
            enabled.add(int(variant_str))
    return enabled


# ── Public: template coverage for API response ────────────────────────────────

def get_template_coverage(coverage: set[str]) -> dict:
    """Return enabled and locked template lists for inclusion in the API response.

    Shape:
        {
            "enabled": ["AP-K12-001", "AP-K12-003", ...],
            "locked": [
                {
                    "id": "AP-K12-006",
                    "name": "Two-Stage Compromise Chain ...",
                    "severity": "critical",
                    "missing": ["network:traffic"],
                    "unlock_with": ["cisco_meraki", "fortigate", "panorama", ...]
                },
                ...
            ]
        }

    When coverage is empty, all templates are reported as enabled (fallback).
    """
    config = load_config()
    template_reqs: dict[str, dict] = config.get("template_requirements", {})

    if not coverage:
        return {
            "enabled": list(template_reqs.keys()),
            "locked": [],
        }

    enabled: list[str] = []
    locked: list[dict] = []

    for tmpl_id, req in template_reqs.items():
        requires_any: list[list[str]] = req.get("requires_any", [])
        if _satisfied(requires_any, coverage):
            enabled.append(tmpl_id)
        else:
            missing = _best_missing(requires_any, coverage)
            locked.append({
                "id": tmpl_id,
                "name": req.get("name", ""),
                "severity": req.get("severity", ""),
                "missing": sorted(missing),
                "unlock_with": _parsers_for_types(missing, config),
            })

    return {"enabled": enabled, "locked": locked}


# ── Convenience: enabled template IDs for parse-time filtering ────────────────

def get_enabled_template_ids(coverage: set[str]) -> set[str]:
    """Return the set of AP-K12-XXX IDs whose requirements are satisfied.

    Used by infer_k12_attack_paths() to skip templates whose data isn't present.
    When coverage is empty, returns all IDs (fallback — run all heuristics).
    """
    config = load_config()
    template_reqs: dict[str, dict] = config.get("template_requirements", {})

    if not coverage:
        return set(template_reqs.keys())

    return {
        tmpl_id
        for tmpl_id, req in template_reqs.items()
        if _satisfied(req.get("requires_any", []), coverage)
    }
