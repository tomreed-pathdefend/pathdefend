"""
CVE enrichment: EPSS scores (FIRST API) + CISA KEV catalog.

EPSS  — Exploit Prediction Scoring System. Probability (0.0–1.0) that a CVE
         will be exploited in the wild in the next 30 days.
         API: https://api.first.org/data/v1/epss?cve=CVE-XXXX,...

KEV   — CISA Known Exploited Vulnerabilities catalog.
         JSON: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Both are fetched once per process and cached with a 24-hour TTL.
Enrichment is always called from a background thread (never blocking uploads).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import date
from typing import Optional

import requests

logger = logging.getLogger("pathdefend.enrichment")

# ---------------------------------------------------------------------------
# Shared HTTP session (connection pool)
# ---------------------------------------------------------------------------

_SESSION = requests.Session()
_SESSION.headers.update({
    "User-Agent": "PathDefend/1.0 (security enrichment; contact@pathdefend.com)",
    "Accept": "application/json",
})

# ---------------------------------------------------------------------------
# CISA KEV catalog
# ---------------------------------------------------------------------------

_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
_KEV_TIMEOUT = 20  # seconds

_kev_set: set[str] = set()
_kev_loaded_at: float = 0.0
_KEV_TTL = 86400  # 24 hours


def get_kev_set() -> set[str]:
    """Return the set of CVE IDs in the CISA KEV catalog. Cached 24 h."""
    global _kev_set, _kev_loaded_at
    now = time.monotonic()
    if _kev_set and (now - _kev_loaded_at) < _KEV_TTL:
        return _kev_set

    try:
        resp = _SESSION.get(_KEV_URL, timeout=_KEV_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        _kev_set = {v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v}
        _kev_loaded_at = now
        logger.info(f"[enrichment] KEV catalog loaded: {len(_kev_set)} CVEs")
    except Exception as exc:
        logger.warning(f"[enrichment] Failed to fetch KEV catalog: {exc}")
        # Return stale cache if available, else empty
    return _kev_set


def is_kev(cve: str) -> bool:
    """Return True if the CVE is in the CISA KEV catalog."""
    return cve.upper() in get_kev_set()


# ---------------------------------------------------------------------------
# FIRST EPSS API
# ---------------------------------------------------------------------------

_EPSS_URL = "https://api.first.org/data/v1/epss"
_EPSS_BATCH = 100   # max CVEs per request
_EPSS_TIMEOUT = 30  # seconds


def get_epss_scores(cves: list[str]) -> dict[str, tuple[float, float]]:
    """
    Fetch EPSS scores for a list of CVEs.
    Returns dict: cve → (epss_score, percentile).
    Batches requests in groups of 100.
    Falls back gracefully on error (returns empty dict for failed batch).
    """
    if not cves:
        return {}

    results: dict[str, tuple[float, float]] = {}
    # Deduplicate and normalize
    unique_cves = list({c.upper() for c in cves if c.upper().startswith("CVE-")})

    for i in range(0, len(unique_cves), _EPSS_BATCH):
        batch = unique_cves[i : i + _EPSS_BATCH]
        try:
            resp = _SESSION.get(
                _EPSS_URL,
                params={"cve": ",".join(batch)},
                timeout=_EPSS_TIMEOUT,
            )
            resp.raise_for_status()
            for item in resp.json().get("data", []):
                cve_id = item.get("cve", "").upper()
                try:
                    epss = float(item.get("epss", 0.0))
                    pct = float(item.get("percentile", 0.0))
                    results[cve_id] = (epss, pct)
                except (ValueError, TypeError):
                    pass
        except Exception as exc:
            logger.warning(f"[enrichment] EPSS batch failed: {exc}")

    return results


# ---------------------------------------------------------------------------
# Combined result
# ---------------------------------------------------------------------------

@dataclass
class CveEnrichment:
    epss: float         # 0.0–1.0 probability of exploitation in next 30 days
    percentile: float   # 0.0–1.0 relative to all CVEs
    is_kev: bool        # In CISA KEV catalog


def enrich_cves(cves: list[str]) -> dict[str, CveEnrichment]:
    """
    Main entry point. Returns enrichment for each CVE.
    Fetches EPSS and KEV in parallel (sequentially for simplicity — both fast).
    """
    kev = get_kev_set()
    epss_map = get_epss_scores(cves)

    out: dict[str, CveEnrichment] = {}
    for cve in cves:
        cve_upper = cve.upper()
        epss_score, epss_pct = epss_map.get(cve_upper, (0.0, 0.0))
        out[cve_upper] = CveEnrichment(
            epss=epss_score,
            percentile=epss_pct,
            is_kev=cve_upper in kev,
        )
    return out


# ---------------------------------------------------------------------------
# Background enrichment worker (called from scans.py thread)
# ---------------------------------------------------------------------------

def enrich_vulns_background(
    tenant_id: str,
    cves: list[str],
    db_session_factory,
    neo4j_driver,
) -> None:
    """
    Fetch EPSS + KEV for the given CVE list and update:
      - Neo4j: Vulnerability.exploitability, Vulnerability.is_kev
      - Postgres: TenantVulnerability.exploitability, TenantVulnerability.is_kev

    Designed to run in a daemon thread. Opens its own DB session.
    """
    if not cves:
        return

    try:
        enrichments = enrich_cves(cves)
    except Exception as exc:
        logger.warning(f"[enrichment] enrich_cves failed: {exc}")
        return

    if not enrichments:
        return

    updated = 0

    # --- Neo4j ---
    neo4j = None
    try:
        neo4j = neo4j_driver.session()
        for cve, e in enrichments.items():
            try:
                neo4j.run(
                    """
                    MATCH (vn:Vulnerability {tenant_id: $tid, cve: $cve})
                    SET vn.exploitability = $epss,
                        vn.epss_percentile = $pct,
                        vn.is_kev = CASE WHEN $kev THEN true ELSE vn.is_kev END
                    """,
                    tid=tenant_id,
                    cve=cve,
                    epss=e.epss,
                    pct=e.percentile,
                    kev=e.is_kev,
                )
            except Exception as exc:
                logger.warning(f"[enrichment] Neo4j update failed for {cve}: {exc}")
    except Exception as exc:
        logger.warning(f"[enrichment] Neo4j session failed: {exc}")
    finally:
        if neo4j:
            try:
                neo4j.close()
            except Exception:
                pass

    # --- Postgres ---
    db = None
    try:
        db = db_session_factory()
        from app.models.vulnerability import TenantVulnerability

        # Batch update: one pass per CVE that has a meaningful EPSS score
        for cve, e in enrichments.items():
            try:
                rows = (
                    db.query(TenantVulnerability)
                    .filter(
                        TenantVulnerability.tenant_id == tenant_id,
                        TenantVulnerability.cve == cve,
                    )
                    .all()
                )
                for row in rows:
                    row.exploitability = e.epss
                    if e.is_kev:
                        row.is_kev = True
                    updated += len(rows)
            except Exception as exc:
                logger.warning(f"[enrichment] Postgres update failed for {cve}: {exc}")

        db.commit()
        logger.info(
            f"[enrichment] Updated {updated} vuln rows for tenant {tenant_id[:8]}… "
            f"({len(enrichments)} CVEs enriched)"
        )
    except Exception as exc:
        logger.warning(f"[enrichment] Postgres session failed: {exc}")
        if db:
            try:
                db.rollback()
            except Exception:
                pass
    finally:
        if db:
            try:
                db.close()
            except Exception:
                pass
