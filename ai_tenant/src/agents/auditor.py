"""
Auditor agent — validates that PathDefend is processing scan data correctly.

Pure API reader: queries /api/v1/scans/ and /api/v1/attack-paths/ directly.
No dependency on upload_summary — can run at any time, independently of uploads.

Checks (in order):
  Layer 1: Scan coverage    — each tool_stack parser has a recent completed scan
  Layer 2: Parser output    — expected asset/vuln counts in result_summary
  Layer 3: Attack paths     — all expected attack paths present in graph
  Layer 4: Real graph       — network scan graph has real Neo4j nodes (not template-only)
"""
import json
import logging
from datetime import datetime
from typing import TYPE_CHECKING

from src.client.pathdefend_client import PathDefendClient

if TYPE_CHECKING:
    from src.config import TenantConfig

logger = logging.getLogger(__name__)

_MIN_ASSETS = 50
_NETWORK_SLUGS = {"cisco_meraki", "fortigate", "sonicwall", "ubiquiti_unifi",
                  "fortigate_policy", "palo_alto_policy", "cisco_acl"}


class AuditorAgent:
    def __init__(self, config: "TenantConfig"):
        self._config = config

    def run_audit(self, sim_date: str | None = None) -> dict:
        """
        Query the PathDefend API and validate product correctness.

        sim_date: optional label for the audit record (defaults to current state sim_date).
        No upload_summary required — reads directly from the API.
        """
        if sim_date is None:
            from src.generators.district_state import load_state
            state = load_state(self._config)
            sim_date = state.sim_date

        checks: list[dict] = []

        # Fetch all scans once — shared across Layer 1, 2, 4
        scans_by_slug, latest_by_slug = self._fetch_scans()

        # ── Layer 1: Scan coverage ───────────────────────────────────────────
        checks.extend(self._check_scan_coverage(scans_by_slug))

        # ── Layer 2: Parser output counts ────────────────────────────────────
        checks.extend(self._check_parser_output(latest_by_slug))

        # ── Layer 3: Attack path coverage ────────────────────────────────────
        checks.extend(self._check_attack_paths())

        # ── Layer 4: Real Neo4j graph traversal ──────────────────────────────
        checks.extend(self._check_real_graph(latest_by_slug))

        # ── Overall result ───────────────────────────────────────────────────
        all_pass = all(c["result"] == "PASS" for c in checks)
        result = "PASS" if all_pass else "FAIL"
        failing = [c for c in checks if c["result"] == "FAIL"]

        audit_record = {
            "tenant_slug": self._config.slug,
            "sim_date": sim_date,
            "audited_at": datetime.utcnow().isoformat() + "Z",
            "result": result,
            "checks": checks,
            "failing_checks": [c["name"] for c in failing],
        }

        consecutive = self._update_consecutive(result)
        audit_record["consecutive_passes"] = consecutive
        self._log_audit(audit_record)

        if result == "PASS":
            logger.info(
                f"[Auditor:{self._config.slug}] PASS for {sim_date} "
                f"— consecutive passes: {consecutive}"
            )
        else:
            logger.warning(
                f"[Auditor:{self._config.slug}] FAIL for {sim_date} "
                f"— failing: " + ", ".join(audit_record["failing_checks"])
            )

        return audit_record

    # ── API fetch ──────────────────────────────────────────────────────────────

    def _fetch_scans(self) -> tuple[dict[str, list], dict[str, dict]]:
        """
        Returns:
          scans_by_slug  — {parser_slug: [scan, ...]}  all completed scans per slug
          latest_by_slug — {parser_slug: scan}          most recent completed scan per slug
        """
        scans_by_slug: dict[str, list] = {}
        latest_by_slug: dict[str, dict] = {}
        try:
            with PathDefendClient(
                self._config.it_admin_email, self._config.it_admin_password
            ) as client:
                all_scans = client.list_scans()

            completed = [s for s in all_scans if s.get("status") == "completed"]
            completed.sort(key=lambda s: s.get("created_at", ""), reverse=True)

            for scan in completed:
                slug = scan.get("parser_slug") or (scan.get("config") or {}).get("parser", "")
                if not slug:
                    continue
                scans_by_slug.setdefault(slug, []).append(scan)
                if slug not in latest_by_slug:
                    latest_by_slug[slug] = scan

        except Exception as exc:
            logger.error(f"[Auditor:{self._config.slug}] Failed to fetch scans: {exc}")

        return scans_by_slug, latest_by_slug

    # ── Check implementations ──────────────────────────────────────────────────

    def _check_scan_coverage(self, scans_by_slug: dict[str, list]) -> list[dict]:
        """Layer 1: every parser in tool_stack has at least one completed scan."""
        checks = []
        tool_stack = self._config.tool_stack

        # active_directory uploads twice (computers + users) — require ≥2 completed scans
        ad_required = 2 if "active_directory" in tool_stack else 0

        missing_slugs = []
        for slug in tool_stack:
            if slug == "active_directory":
                count = len(scans_by_slug.get("active_directory", []))
                if count < ad_required:
                    missing_slugs.append(f"active_directory (need 2, found {count})")
            elif slug not in scans_by_slug:
                missing_slugs.append(slug)

        checks.append({
            "name": "all_parsers_have_scans",
            "layer": 1,
            "result": "PASS" if not missing_slugs else "FAIL",
            "detail": (
                f"All {len(tool_stack)} tool-stack parsers have completed scans."
                if not missing_slugs
                else f"Missing completed scans for: {missing_slugs}"
            ),
        })

        # Parse errors across latest scan per slug
        total_parse_errors = 0
        for slug in tool_stack:
            if slug in scans_by_slug:
                latest = scans_by_slug[slug][0]
                total_parse_errors += (latest.get("result_summary") or {}).get("parse_errors", 0)

        checks.append({
            "name": "no_parse_errors",
            "layer": 1,
            "result": "PASS" if total_parse_errors == 0 else "FAIL",
            "detail": f"{total_parse_errors} parse errors across latest scans",
        })

        return checks

    def _check_parser_output(self, latest_by_slug: dict[str, dict]) -> list[dict]:
        """Layer 2: asset counts and per-tool sanity checks from result_summary."""
        checks = []

        total_assets = sum(
            (s.get("result_summary") or {}).get("assets_discovered", 0)
            for s in latest_by_slug.values()
        )
        checks.append({
            "name": "sufficient_assets_discovered",
            "layer": 2,
            "result": "PASS" if total_assets >= _MIN_ASSETS else "FAIL",
            "detail": f"{total_assets} total assets across all parsers (minimum {_MIN_ASSETS})",
        })

        if "defender_endpoint" in self._config.tool_stack:
            scan = latest_by_slug.get("defender_endpoint")
            if scan:
                d_assets = (scan.get("result_summary") or {}).get("assets_discovered", 0)
                checks.append({
                    "name": "defender_produced_assets",
                    "layer": 2,
                    "result": "PASS" if d_assets >= 10 else "FAIL",
                    "detail": f"Defender discovered {d_assets} assets",
                })

        if "tenable" in self._config.tool_stack:
            if latest_by_slug.get("tenable"):
                checks.append({
                    "name": "tenable_scan_completed",
                    "layer": 2,
                    "result": "PASS",
                    "detail": "Tenable scan completed",
                })

        if "defender_vuln" in self._config.tool_stack:
            if latest_by_slug.get("defender_vuln"):
                checks.append({
                    "name": "defender_vuln_scan_completed",
                    "layer": 2,
                    "result": "PASS",
                    "detail": "Defender Vulnerability Management scan completed",
                })

        if "chrome_management" in self._config.tool_stack:
            scan = latest_by_slug.get("chrome_management")
            if scan:
                cm_assets = (scan.get("result_summary") or {}).get("assets_discovered", 0)
                checks.append({
                    "name": "chrome_management_scan_completed",
                    "layer": 2,
                    "result": "PASS" if cm_assets >= 100 else "FAIL",
                    "detail": f"Chrome Management discovered {cm_assets} Chromebooks (minimum 100)",
                })

        for fw_slug, fw_label in [
            ("fortigate_policy", "FortiGate Firewall Policy"),
            ("palo_alto_policy", "Palo Alto Security Policy"),
            ("cisco_acl", "Cisco ACL"),
        ]:
            if fw_slug in self._config.tool_stack:
                scan = latest_by_slug.get(fw_slug)
                checks.append({
                    "name": f"{fw_slug}_scan_completed",
                    "layer": 2,
                    "result": "PASS" if scan else "FAIL",
                    "detail": (
                        f"{fw_label} scan completed."
                        if scan
                        else f"{fw_label} scan not found — firewall policy not uploaded"
                    ),
                })

        return checks

    def _check_attack_paths(self) -> list[dict]:
        """Layer 3: all expected attack paths present in the graph."""
        required = set(self._config.expected_attack_paths)
        checks = []
        try:
            with PathDefendClient(
                self._config.it_admin_email, self._config.it_admin_password
            ) as client:
                attack_paths = client.get_attack_paths()

            found_slugs: set[str] = set()
            for ap in attack_paths:
                slug = ap.get("pattern_id") or ap.get("slug") or ap.get("id") or ""
                if slug:
                    found_slugs.add(slug)

            missing = required - found_slugs

            checks.append({
                "name": "all_attack_paths_present",
                "layer": 3,
                "result": "PASS" if not missing else "FAIL",
                "detail": (
                    f"Found {len(found_slugs)} attack paths. "
                    + (f"Missing: {sorted(missing)}" if missing else f"All {len(required)} required paths present.")
                ),
                "found_paths": sorted(found_slugs),
                "missing_paths": sorted(missing),
            })

            for slug in sorted(required):
                checks.append({
                    "name": f"attack_path_{slug}",
                    "layer": 3,
                    "result": "PASS" if slug in found_slugs else "FAIL",
                    "detail": f"{slug} {'present' if slug in found_slugs else 'MISSING'}",
                })

        except Exception as exc:
            checks.append({
                "name": "attack_path_api_reachable",
                "layer": 3,
                "result": "FAIL",
                "detail": f"Could not fetch attack paths: {exc}",
            })

        return checks

    def _check_real_graph(self, latest_by_slug: dict[str, dict]) -> list[dict]:
        """
        Layer 4: verify attack path graph contains real Neo4j traversal nodes,
        not just K-12 synthetic templates (ids starting with 'k12_').
        """
        network_scan = next(
            (latest_by_slug[slug] for slug in _NETWORK_SLUGS if slug in latest_by_slug),
            None,
        )
        if not network_scan:
            return [{
                "name": "real_graph_traversal",
                "layer": 4,
                "result": "FAIL",
                "detail": "No network scan found — cannot verify real Neo4j graph traversal",
            }]

        scan_id = network_scan.get("id", "")
        if not scan_id:
            return [{
                "name": "real_graph_traversal",
                "layer": 4,
                "result": "FAIL",
                "detail": "Network scan missing id",
            }]

        try:
            with PathDefendClient(
                self._config.it_admin_email, self._config.it_admin_password
            ) as client:
                graph = client.get_scan_graph(scan_id)

            nodes = graph.get("nodes", [])
            real_nodes = [n for n in nodes if not n.get("id", "").startswith("k12_")]
            template_nodes = [n for n in nodes if n.get("id", "").startswith("k12_")]

            has_real = len(real_nodes) >= 3
            no_templates = len(template_nodes) == 0

            if has_real and no_templates:
                result_str = "PASS"
                detail = (
                    f"{len(real_nodes)} real Neo4j nodes, 0 template nodes "
                    f"(scan {scan_id[:8]}…). Real graph traversal confirmed."
                )
            elif not has_real:
                result_str = "FAIL"
                detail = (
                    f"{len(real_nodes)} real Neo4j nodes, {len(template_nodes)} template nodes "
                    f"(scan {scan_id[:8]}…). FAIL: insufficient real nodes."
                )
            else:
                result_str = "FAIL"
                detail = (
                    f"{len(real_nodes)} real Neo4j nodes, {len(template_nodes)} template nodes "
                    f"(scan {scan_id[:8]}…). FAIL: template nodes present."
                )

            return [{"name": "real_graph_traversal", "layer": 4, "result": result_str, "detail": detail}]

        except Exception as exc:
            return [{
                "name": "real_graph_traversal",
                "layer": 4,
                "result": "FAIL",
                "detail": f"Could not fetch scan graph: {exc}",
            }]

    # ── Consecutive pass tracking ──────────────────────────────────────────────

    def _update_consecutive(self, result: str) -> int:
        data = self._load_passes()
        if result == "PASS":
            data["consecutive"] = data.get("consecutive", 0) + 1
        else:
            data["consecutive"] = 0
        data["last_result"] = result
        data["last_updated"] = datetime.utcnow().isoformat() + "Z"
        self._save_passes(data)
        return data["consecutive"]

    def _load_passes(self) -> dict:
        if self._config.passes_file.exists():
            with open(self._config.passes_file) as f:
                return json.load(f)
        return {"consecutive": 0}

    def _save_passes(self, data: dict) -> None:
        self._config.logs_dir.mkdir(parents=True, exist_ok=True)
        with open(self._config.passes_file, "w") as f:
            json.dump(data, f, indent=2)

    # ── Logging ───────────────────────────────────────────────────────────────

    def _log_audit(self, record: dict) -> None:
        self._config.logs_dir.mkdir(parents=True, exist_ok=True)
        audit_log = self._config.logs_dir / "audit_log.jsonl"
        with open(audit_log, "a") as f:
            f.write(json.dumps(record) + "\n")
