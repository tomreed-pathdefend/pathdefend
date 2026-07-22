"""
IT Admin agent — simulates the IT Admin for this tenant's school district.

Responsibilities:
  1. Generate daily scan exports from district state
  2. Upload each scan to the PathDefend backend
  3. Wait for processing to complete
  4. Log results to logs/upload_log.jsonl
  5. Return upload summary for the Auditor to evaluate

Runs every day (advance 1) or on demand for accelerated mode.
"""
import json
import logging
from datetime import datetime
from typing import TYPE_CHECKING

from src.generators.district_state import load_state
from src.generators.weekly_generator import generate_daily_scans, ScanSpec
from src.client.pathdefend_client import PathDefendClient

if TYPE_CHECKING:
    from src.config import TenantConfig

logger = logging.getLogger(__name__)


class ITAdminAgent:
    def __init__(self, config: "TenantConfig"):
        self._config = config
        self._log_file = config.logs_dir / "upload_log.jsonl"

    def run_daily_upload(self) -> dict:
        """
        Generate and upload all daily scans.
        Returns a summary dict consumed by the Auditor agent.
        """
        state = load_state(self._config)
        sim_date = state.sim_date
        scans = generate_daily_scans(state, self._config)

        logger.info(
            f"[ITAdmin:{self._config.slug}] Starting daily upload "
            f"for sim_date={sim_date} ({len(scans)} scans)"
        )

        results: list[dict] = []
        errors: list[str] = []

        attack_paths_report: dict = {}
        with PathDefendClient(
            self._config.it_admin_email, self._config.it_admin_password
        ) as client:
            for spec in scans:
                result = self._upload_one(client, spec, sim_date)
                if result.get("error"):
                    errors.append(f"{spec.parser_slug}: {result['error']}")
                results.append(result)

            # After all scans uploaded, fetch the full graph-time attack paths.
            # This is the deduplicated set from GET /api/v1/attack-paths/ —
            # richer than per-scan parse-time paths in result_summary.
            try:
                attack_paths_report = self._build_attack_paths_report(
                    client.get_attack_paths()
                )
                logger.info(
                    f"[ITAdmin:{self._config.slug}] Attack paths: "
                    f"{attack_paths_report['total_instances']} instances across "
                    f"{len(attack_paths_report['templates'])} templates"
                )
            except Exception as exc:
                logger.warning(f"[ITAdmin:{self._config.slug}] get_attack_paths failed: {exc}")
                attack_paths_report = {"error": str(exc)}

        summary = {
            "tenant_slug": self._config.slug,
            "sim_date": sim_date,
            "uploaded_at": datetime.utcnow().isoformat() + "Z",
            "scans": results,
            "total_uploaded": len([r for r in results if not r.get("error")]),
            "total_errors": len(errors),
            "errors": errors,
            "attack_paths_report": attack_paths_report,
        }

        self._log(summary)
        logger.info(
            f"[ITAdmin:{self._config.slug}] Upload complete: "
            f"{summary['total_uploaded']}/{len(scans)} scans, {len(errors)} errors"
        )
        return summary

    def generate_local_only(self) -> dict:
        """
        Generate scan files for the current sim_date and save them locally.
        Does NOT upload to the backend — for manual upload testing.
        Returns a summary with paths to saved files.
        """
        state = load_state(self._config)
        sim_date = state.sim_date
        scans = generate_daily_scans(state, self._config)

        logger.info(
            f"[ITAdmin:{self._config.slug}] Generating {len(scans)} files locally "
            f"for sim_date={sim_date} (no upload)"
        )

        upload_dir = self._config.logs_dir.parent / "scan-uploads" / sim_date
        upload_dir.mkdir(parents=True, exist_ok=True)

        saved = []
        for spec in scans:
            ext = spec.content_type if spec.content_type in ("json", "txt") else "csv"
            local_path = upload_dir / f"{spec.parser_slug}.{ext}"
            local_path.write_text(spec.file_content, encoding="utf-8")
            saved.append(str(local_path))
            logger.info(f"[ITAdmin:{self._config.slug}] Saved {local_path.name}")

        return {
            "tenant_slug": self._config.slug,
            "sim_date": sim_date,
            "files": saved,
            "total_files": len(saved),
        }

    # Backward-compat alias
    run_weekly_upload = run_daily_upload

    def _upload_one(self, client: PathDefendClient, spec: ScanSpec, sim_date: str) -> dict:
        """Upload a single scan file. Returns result dict. Retries once on timeout."""
        import time
        last_exc = None
        for attempt in range(3):
            if attempt > 0:
                wait = 30 * attempt
                logger.warning(
                    f"[ITAdmin:{self._config.slug}] Retrying {spec.parser_slug} "
                    f"(attempt {attempt + 1}/3) after {wait}s — {last_exc}"
                )
                time.sleep(wait)
            try:
                # Save local copy under tenants/{slug}/scan-uploads/{sim_date}/
                upload_dir = self._config.logs_dir.parent / "scan-uploads" / sim_date
                upload_dir.mkdir(parents=True, exist_ok=True)
                ext = spec.content_type if spec.content_type in ("json", "txt") else "csv"
                local_path = upload_dir / f"{spec.parser_slug}.{ext}"
                local_path.write_text(spec.file_content, encoding="utf-8")

                if spec.content_type == "json":
                    scan = client.upload_scan_json(
                        name=spec.name,
                        parser_slug=spec.parser_slug,
                        file_content=spec.file_content,
                        filename=spec.filename,
                        scan_date=sim_date,
                    )
                else:
                    scan = client.upload_scan(
                        name=spec.name,
                        parser_slug=spec.parser_slug,
                        file_content=spec.file_content,
                        filename=spec.filename,
                        scan_date=sim_date,
                    )

                scan_id = scan.get("id", "")
                logger.info(f"[ITAdmin:{self._config.slug}] Uploaded {spec.parser_slug} → scan_id={scan_id}")

                completed = client.wait_for_completion(scan_id)
                summary = completed.get("result_summary") or {}

                return {
                    "parser_slug": spec.parser_slug,
                    "scan_id": scan_id,
                    "status": "completed",
                    "assets_discovered": summary.get("assets_discovered", 0),
                    "attack_paths": summary.get("attack_paths", []),
                    "risk_score": summary.get("risk_score"),
                    "parse_errors": summary.get("parse_errors", 0),
                }

            except Exception as exc:
                last_exc = exc

        logger.error(f"[ITAdmin:{self._config.slug}] Failed {spec.parser_slug} after 3 attempts: {last_exc}")
        return {
            "parser_slug": spec.parser_slug,
            "scan_id": "",
            "status": "failed",
            "error": str(last_exc),
        }

    def _build_attack_paths_report(self, raw_paths: list[dict]) -> dict:
        """
        Analyse the full deduplicated attack path list from GET /api/v1/attack-paths/.

        Returns a report with:
          - total_instances: total surviving paths after dedup
          - templates: one entry per pattern_id with:
              - template_id, name, severity
              - instance_count: how many dedup buckets fired for this template
              - top_risk_path: the highest composite_score instance (what the UI
                displays first — this is the one that matters most)
              - all_instances: full list so we can explain why count > 1
              - why_multiple: plain-English explanation when instance_count > 1

        Why a template can have multiple instances:
          Dedup key = (entry_type, internet_facing, entry_subnet, target_node_id).
          Two paths collapse only when ALL FOUR match. Different entry subnets
          (e.g. student VLAN at school A vs school B) or different target nodes
          (DC vs SIS server) produce separate surviving instances even for the
          same template. So AP-K12-004 can fire once per school's student subnet
          × each reachable critical server.
        """
        # Group all instances by template
        by_template: dict[str, list[dict]] = {}
        for p in raw_paths:
            tid = p.get("pattern_id") or p.get("slug") or p.get("id", "UNKNOWN")
            by_template.setdefault(tid, []).append(p)

        templates = []
        for tid, instances in sorted(by_template.items()):
            # Top risk = highest composite_score, falling back to risk_score
            top = max(
                instances,
                key=lambda x: (x.get("composite_score") or x.get("risk_score") or 0),
            )

            # Build why_multiple explanation when more than one instance
            why_multiple = None
            if len(instances) > 1:
                entry_subnets = {i.get("entry", "?") for i in instances}
                targets = {i.get("target", "?") for i in instances}
                if len(targets) > 1 and len(entry_subnets) > 1:
                    why_multiple = (
                        f"{len(instances)} instances: different entry subnets "
                        f"({len(entry_subnets)} distinct) AND different targets "
                        f"({len(targets)} distinct) — each combination is a separate dedup bucket."
                    )
                elif len(targets) > 1:
                    why_multiple = (
                        f"{len(instances)} instances: same entry type/subnet but "
                        f"{len(targets)} different target nodes — one bucket per target."
                    )
                else:
                    why_multiple = (
                        f"{len(instances)} instances: same target but "
                        f"{len(entry_subnets)} different entry subnets — "
                        f"one bucket per subnet (e.g. one per school building VLAN)."
                    )

            templates.append({
                "template_id": tid,
                "name": top.get("name", ""),
                "severity": top.get("severity", ""),
                "instance_count": len(instances),
                "top_risk_path": {
                    "entry": top.get("entry", ""),
                    "target": top.get("target", ""),
                    "risk_score": top.get("risk_score"),
                    "composite_score": top.get("composite_score"),
                    "entry_count": top.get("entry_count"),
                    "total_entry_count": top.get("total_entry_count"),
                    "entry_assets": top.get("entry_assets", []),
                    "techniques": top.get("techniques", []),
                    "cves": top.get("cves", []),
                },
                "why_multiple": why_multiple,
                "all_instances": [
                    {
                        "entry": i.get("entry", ""),
                        "target": i.get("target", ""),
                        "risk_score": i.get("risk_score"),
                        "composite_score": i.get("composite_score"),
                        "entry_count": i.get("entry_count"),
                        "severity": i.get("severity", ""),
                    }
                    for i in sorted(
                        instances,
                        key=lambda x: (x.get("composite_score") or x.get("risk_score") or 0),
                        reverse=True,
                    )
                ],
            })

        return {
            "total_instances": len(raw_paths),
            "template_count": len(by_template),
            "templates": templates,
        }

    def _log(self, summary: dict) -> None:
        self._config.logs_dir.mkdir(parents=True, exist_ok=True)
        with open(self._log_file, "a") as f:
            f.write(json.dumps(summary) + "\n")
