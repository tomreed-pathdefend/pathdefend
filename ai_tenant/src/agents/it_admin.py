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

        with PathDefendClient(
            self._config.it_admin_email, self._config.it_admin_password
        ) as client:
            for spec in scans:
                result = self._upload_one(client, spec, sim_date)
                if result.get("error"):
                    errors.append(f"{spec.parser_slug}: {result['error']}")
                results.append(result)

        summary = {
            "tenant_slug": self._config.slug,
            "sim_date": sim_date,
            "uploaded_at": datetime.utcnow().isoformat() + "Z",
            "scans": results,
            "total_uploaded": len([r for r in results if not r.get("error")]),
            "total_errors": len(errors),
            "errors": errors,
        }

        self._log(summary)
        logger.info(
            f"[ITAdmin:{self._config.slug}] Upload complete: "
            f"{summary['total_uploaded']}/{len(scans)} scans, {len(errors)} errors"
        )
        return summary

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

    def _log(self, summary: dict) -> None:
        self._config.logs_dir.mkdir(parents=True, exist_ok=True)
        with open(self._log_file, "a") as f:
            f.write(json.dumps(summary) + "\n")
