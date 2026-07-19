from collections import Counter

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.alert import TenantAlert
from app.models.asset import TenantAsset
from app.models.scan import Scan, ScanStatus
from app.models.vulnerability import TenantVulnerability


def build_tenant_context(tenant_id: str, db: Session, neo4j) -> str:
    """
    Build a system-prompt suffix with live, tenant-scoped data from RDS and Neo4j.
    Each section degrades gracefully — missing tables return empty strings.
    Token budget target: ~600 tokens.
    """
    sections: list[str] = []

    # ── 1. Asset inventory ────────────────────────────────────────────────────
    try:
        total_assets = db.query(func.count(TenantAsset.id)).filter(
            TenantAsset.tenant_id == tenant_id
        ).scalar() or 0

        if total_assets > 0:
            type_rows = (
                db.query(TenantAsset.asset_type, func.count(TenantAsset.id))
                .filter(TenantAsset.tenant_id == tenant_id)
                .group_by(TenantAsset.asset_type)
                .order_by(func.count(TenantAsset.id).desc())
                .limit(5)
                .all()
            )
            type_summary = ", ".join(
                f"{t or 'Unknown'}: {c}" for t, c in type_rows
            )

            internet_facing = db.query(func.count(TenantAsset.id)).filter(
                TenantAsset.tenant_id == tenant_id,
                TenantAsset.is_internet_facing == True,  # noqa: E712
            ).scalar() or 0

            critical_assets = (
                db.query(TenantAsset)
                .filter(
                    TenantAsset.tenant_id == tenant_id,
                    TenantAsset.criticality == "critical",
                )
                .order_by(TenantAsset.is_internet_facing.desc())
                .limit(5)
                .all()
            )
            critical_names = ", ".join(
                a.display_name or a.ip_address or a.raw_id
                for a in critical_assets
            )

            lines = [
                f"Total assets: {total_assets} | By type: {type_summary}",
                f"Internet-facing: {internet_facing} | Critical assets: {len(critical_assets)}",
            ]
            if critical_names:
                lines.append(f"Top critical assets: {critical_names}")
            sections.append("ASSET INVENTORY\n" + "\n".join(f"- {l}" for l in lines))
    except Exception:
        pass

    # ── 2. Vulnerabilities ────────────────────────────────────────────────────
    try:
        total_vulns = db.query(func.count(TenantVulnerability.id)).filter(
            TenantVulnerability.tenant_id == tenant_id
        ).scalar() or 0

        if total_vulns > 0:
            kev_count = db.query(func.count(TenantVulnerability.id)).filter(
                TenantVulnerability.tenant_id == tenant_id,
                TenantVulnerability.is_kev == True,  # noqa: E712
            ).scalar() or 0

            critical_count = db.query(func.count(TenantVulnerability.id)).filter(
                TenantVulnerability.tenant_id == tenant_id,
                TenantVulnerability.cvss_score >= 9.0,
            ).scalar() or 0

            avg_cvss_row = db.query(func.avg(TenantVulnerability.cvss_score)).filter(
                TenantVulnerability.tenant_id == tenant_id,
                TenantVulnerability.cvss_score != None,  # noqa: E711
            ).scalar()
            avg_cvss = round(float(avg_cvss_row), 1) if avg_cvss_row else 0.0

            top_vulns = (
                db.query(TenantVulnerability)
                .filter(TenantVulnerability.tenant_id == tenant_id)
                .order_by(
                    TenantVulnerability.is_kev.desc(),
                    TenantVulnerability.cvss_score.desc(),
                )
                .limit(5)
                .all()
            )
            vuln_lines = []
            for v in top_vulns:
                kev_flag = " [KEV]" if v.is_kev else ""
                asset = v.asset_name or v.asset_ip or v.asset_raw_id
                vuln_lines.append(
                    f"{v.cve}{kev_flag} CVSS {v.cvss_score or '?'} on {asset}"
                )

            lines = [
                f"Total: {total_vulns} | KEV (CISA Known Exploited): {kev_count} | CVSS≥9: {critical_count} | Avg CVSS: {avg_cvss}",
            ]
            if vuln_lines:
                lines.append("Top CVEs: " + "; ".join(vuln_lines))
            sections.append("VULNERABILITIES\n" + "\n".join(f"- {l}" for l in lines))
    except Exception:
        pass

    # ── 3. Active alerts (MITRE detections) ───────────────────────────────────
    try:
        total_alerts = db.query(func.count(TenantAlert.id)).filter(
            TenantAlert.tenant_id == tenant_id
        ).scalar() or 0

        if total_alerts > 0:
            critical_alerts = db.query(func.count(TenantAlert.id)).filter(
                TenantAlert.tenant_id == tenant_id,
                TenantAlert.severity == "critical",
            ).scalar() or 0

            unique_techniques = db.query(func.count(func.distinct(TenantAlert.mitre_technique))).filter(
                TenantAlert.tenant_id == tenant_id
            ).scalar() or 0

            top_alerts = (
                db.query(TenantAlert)
                .filter(TenantAlert.tenant_id == tenant_id)
                .order_by(TenantAlert.severity.asc())  # critical < high < medium < low alphabetically works for severity sort
                .limit(5)
                .all()
            )
            alert_lines = []
            for al in top_alerts:
                asset = al.asset_name or al.asset_ip or al.asset_raw_id
                alert_lines.append(
                    f"{al.mitre_technique} ({al.category or 'unknown'}) on {asset} [{al.severity}]"
                )

            lines = [
                f"Total: {total_alerts} | Critical: {critical_alerts} | Unique MITRE techniques: {unique_techniques}",
            ]
            if alert_lines:
                lines.append("Top alerts: " + "; ".join(alert_lines))
            sections.append("ACTIVE ALERTS (MITRE ATT&CK)\n" + "\n".join(f"- {l}" for l in lines))
    except Exception:
        pass

    # ── 4. Scan history ────────────────────────────────────────────────────────
    try:
        recent_scans = (
            db.query(Scan)
            .filter(
                Scan.tenant_id == tenant_id,
                Scan.status == ScanStatus.completed,
            )
            .order_by(Scan.created_at.desc())
            .limit(5)
            .all()
        )
        if recent_scans:
            scan_lines = []
            for s in recent_scans:
                date = s.created_at.strftime("%Y-%m-%d") if s.created_at else "unknown date"
                parser = (s.config or {}).get("parser", s.provider)
                scan_lines.append(f"{s.name} ({parser}, {date})")
            sections.append(
                "RECENT SCANS\n" + "\n".join(f"- {l}" for l in scan_lines)
            )
    except Exception:
        pass

    # ── 5. Attack paths (aggregated across all completed scans) ───────────────
    # Individual scans only fire paths for the tools they include (e.g. Meraki
    # alone can't fire AP-K12-001). The full picture requires unioning across
    # all scans — the same logic the GET /api/v1/attack-paths/ endpoint uses.
    try:
        all_scans = (
            db.query(Scan)
            .filter(
                Scan.tenant_id == tenant_id,
                Scan.status == ScanStatus.completed,
            )
            .all()
        )
        if all_scans:
            max_risk = max(
                ((s.result_summary or {}).get("risk_score", 0) for s in all_scans),
                default=0,
            )
            # Union attack_paths from all scans; handles both dict and string formats
            seen_ids: set[str] = set()
            path_labels: list[str] = []
            for scan in all_scans:
                for ap in (scan.result_summary or {}).get("attack_paths", []):
                    if isinstance(ap, dict):
                        pid = ap.get("id") or ap.get("name", "")
                        label = ap.get("name") or pid
                    else:
                        pid = label = str(ap)
                    if pid and pid not in seen_ids:
                        seen_ids.add(pid)
                        path_labels.append(label)

            lines = [
                f"Risk score: {max_risk}/10 | Active attack paths: {len(seen_ids)}",
            ]
            if path_labels:
                lines.append("Detected paths: " + ", ".join(path_labels[:6]))
            sections.append("ATTACK PATHS\n" + "\n".join(f"- {l}" for l in lines))
    except Exception:
        pass

    # ── 6. Live Neo4j graph traversal ─────────────────────────────────────────
    if neo4j:
        try:
            graph_lines: list[str] = []

            # Edge counts
            edge_result = neo4j.run(
                """
                MATCH (a:Asset {tenant_id: $tid})-[e:CAN_REACH]->(b:Asset {tenant_id: $tid})
                RETURN count(e) AS total_edges,
                       count(DISTINCT a) AS source_nodes,
                       count(DISTINCT b) AS target_nodes
                """,
                tid=tenant_id,
            )
            edge_row = edge_result.single()
            if edge_row and edge_row["total_edges"]:
                graph_lines.append(
                    f"Network edges (CAN_REACH): {edge_row['total_edges']} connections "
                    f"across {edge_row['source_nodes']} source nodes → {edge_row['target_nodes']} target nodes"
                )

            # Internet-facing → critical attack paths
            path_result = neo4j.run(
                """
                MATCH (entry:Asset {tenant_id: $tid, internet_facing: true})
                      -[:CAN_REACH*1..4]->
                      (target:Asset {tenant_id: $tid, critical: true})
                WHERE entry <> target
                RETURN entry.name AS entry, target.name AS target
                LIMIT 5
                """,
                tid=tenant_id,
            )
            paths = [(r["entry"], r["target"]) for r in path_result]
            if paths:
                path_desc = "; ".join(f"{e} → {t}" for e, t in paths)
                graph_lines.append(f"Live attack paths (internet-facing → critical): {path_desc}")

            if graph_lines:
                sections.append("GRAPH REACHABILITY\n" + "\n".join(f"- {l}" for l in graph_lines))
        except Exception:
            pass

    if not sections:
        return ""

    return (
        "\n\nYour tenant's live security data (use this to answer questions specifically about this organization):\n\n"
        + "\n\n".join(sections)
    )
