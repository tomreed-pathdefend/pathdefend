"""
Customer Success Agent — Jordan Kim, CS Manager for Lakewood Unified School District.

Runs in two modes:
  1. Weekly check (every weekly cycle) — scans for immediate escalation triggers.
  2. Monthly check-in (first Monday of each sim month) — full health review and report.

When real customers arrive, the monthly report format (logs/cs/YYYY-MM.json) becomes
the real CS CRM record, and the escalation log (logs/cs/escalations.jsonl) becomes
the real escalation queue for the CS team.

Health score (0–100):
  - Consecutive passes  (40 pts) — min(consecutive * 8, 40)
  - Avg CSAT 4-week avg (40 pts) — (avg / 5.0) * 40
  - 4-week pass rate    (20 pts) — pass_rate * 20

Status thresholds:
  - green  ≥ 85 — healthy, no action needed
  - amber  65–84 — watch, flag to engineering
  - red    < 65 — escalate, blocks "customer-ready" milestone
"""
import json
import logging
from datetime import date, datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from src.config import TenantConfig

logger = logging.getLogger(__name__)

# ── Health score thresholds ────────────────────────────────────────────────────
HEALTH_GREEN = 85
HEALTH_AMBER = 65

# ── Escalation triggers ────────────────────────────────────────────────────────
CSAT_ESCALATE = 3.0   # immediate escalation if single session below this
CSAT_WATCH = 3.5      # escalate if 2+ consecutive sessions below this


class CSAgent:
    """
    Customer Success Agent. Monitors Lakewood's health via audit and CSAT logs.
    Does not call the PathDefend API directly — reads only from local log files.
    """

    def __init__(self, config: "TenantConfig"):
        self._config = config
        self._cs_dir = config.logs_dir / "cs"
        self._csat_dir = config.logs_dir / "csat"
        self._cs_dir.mkdir(parents=True, exist_ok=True)

    # ── Public interface ───────────────────────────────────────────────────────

    def run_weekly_check(
        self,
        sim_date: str,
        audit_record: dict,
        csat_record: dict | None,
    ) -> dict:
        """
        Run after every weekly cycle. Checks escalation triggers.
        Returns a summary dict. Never raises — all errors are caught.
        """
        result = {
            "sim_date": sim_date,
            "checked_at": datetime.utcnow().isoformat() + "Z",
            "escalations": [],
        }
        try:
            escalations = self._check_escalation_triggers(
                sim_date, audit_record, csat_record
            )
            result["escalations"] = escalations

            for esc in escalations:
                self._log_escalation(esc)
                logger.warning(
                    f"[CSAgent:{self._config.slug}] ESCALATION: "
                    f"{esc['trigger']} — {esc['detail']}"
                )

            if not escalations:
                logger.info(
                    f"[CSAgent:{self._config.slug}] Weekly check {sim_date} — "
                    f"no escalation triggers"
                )
        except Exception as exc:
            logger.error(f"[CSAgent:{self._config.slug}] Weekly check failed: {exc}")
            result["error"] = str(exc)

        return result

    def run_monthly_checkin(self, sim_date: str) -> dict:
        """
        Full monthly health review. Runs on first Monday of sim month.
        Writes logs/cs/YYYY-MM.json. Never raises.
        """
        month = sim_date[:7]  # "YYYY-MM"
        report_path = self._cs_dir / f"{month}.json"

        try:
            passes_data = self._load_passes()
            consecutive = passes_data.get("consecutive", 0)

            audit_records = self._load_recent_audits(weeks=4)
            csat_summary = self._load_csat_summary()
            escalations_this_month = self._load_escalations_this_month(month)

            # ── Compute health score ─────────────────────────────────────────
            consecutive_pts = min(consecutive * 8, 40)

            avg_csat = csat_summary.get("avg_csat_4wk")
            csat_pts = round((avg_csat / 5.0) * 40, 1) if avg_csat else 0.0

            pass_rate = self._compute_pass_rate(audit_records)
            reliability_pts = round(pass_rate * 20, 1)

            health_score = round(consecutive_pts + csat_pts + reliability_pts)

            if health_score >= HEALTH_GREEN:
                status = "green"
            elif health_score >= HEALTH_AMBER:
                status = "amber"
            else:
                status = "red"

            # ── Narrative highlights and concerns ────────────────────────────
            highlights, concerns = self._build_narrative(
                consecutive, avg_csat, pass_rate, audit_records, csat_summary
            )

            # ── Recommended action ───────────────────────────────────────────
            action = self._recommend_action(status, concerns, escalations_this_month)

            report = {
                "month": month,
                "tenant": self._config.slug,
                "tenant_name": self._config.tenant_name,
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "sim_date": sim_date,
                "health_score": health_score,
                "status": status,
                "consecutive_passes": consecutive,
                "avg_csat_4wk": avg_csat,
                "pass_rate_4wk": round(pass_rate, 2),
                "score_breakdown": {
                    "consecutive_passes_pts": consecutive_pts,
                    "csat_pts": csat_pts,
                    "reliability_pts": reliability_pts,
                },
                "highlights": highlights,
                "concerns": concerns,
                "action": action,
                "escalations_this_month": escalations_this_month,
            }

            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)

            logger.info(
                f"[CSAgent:{self._config.slug}] Monthly check-in {month} — "
                f"health={health_score} ({status}) | "
                f"consecutive={consecutive} | csat={avg_csat} | "
                f"pass_rate={pass_rate:.0%}"
            )
            return report

        except Exception as exc:
            logger.error(
                f"[CSAgent:{self._config.slug}] Monthly check-in failed: {exc}"
            )
            error_report = {
                "month": month,
                "tenant": self._config.slug,
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "sim_date": sim_date,
                "error": str(exc),
                "health_score": 0,
                "status": "red",
            }
            with open(report_path, "w") as f:
                json.dump(error_report, f, indent=2)
            return error_report

    @staticmethod
    def is_first_monday_of_month(sim_date: str) -> bool:
        """True if sim_date is the first Monday of its calendar month."""
        try:
            d = date.fromisoformat(sim_date)
            return d.weekday() == 0 and d.day <= 7  # Monday, within first 7 days
        except ValueError:
            return False

    # ── Escalation logic ───────────────────────────────────────────────────────

    def _check_escalation_triggers(
        self,
        sim_date: str,
        audit_record: dict,
        csat_record: dict | None,
    ) -> list[dict]:
        """Returns a list of escalation dicts (may be empty)."""
        escalations = []

        # Trigger 1: audit FAIL
        if audit_record.get("result") == "FAIL":
            failing = audit_record.get("failing_checks", [])
            escalations.append({
                "date": sim_date,
                "trigger": "audit_fail",
                "detail": f"Weekly audit FAIL — failing checks: {', '.join(failing)}",
                "severity": "high",
            })

        # Trigger 2: zero attack paths detected
        checks = audit_record.get("checks", [])
        ap_check = next(
            (c for c in checks if c.get("name") == "all_attack_paths_present"),
            None,
        )
        if ap_check and ap_check.get("found_paths") == []:
            escalations.append({
                "date": sim_date,
                "trigger": "no_attack_paths",
                "detail": "Zero attack paths detected — product may not be processing scan data",
                "severity": "critical",
            })

        # Trigger 3: single session CSAT below hard floor
        if csat_record and csat_record.get("session_csat") is not None:
            csat = csat_record["session_csat"]
            if csat < CSAT_ESCALATE:
                escalations.append({
                    "date": sim_date,
                    "trigger": "csat_below_3",
                    "detail": f"session_csat={csat:.2f} below floor of {CSAT_ESCALATE}",
                    "severity": "high",
                })

        # Trigger 4: two consecutive sessions below watch threshold
        if csat_record and csat_record.get("session_csat") is not None:
            csat_summary = self._load_csat_summary()
            recent = csat_summary.get("sessions", [])[-2:]
            if len(recent) == 2:
                both_low = all(
                    s.get("session_csat") is not None
                    and s["session_csat"] < CSAT_WATCH
                    for s in recent
                )
                if both_low:
                    scores = [s["session_csat"] for s in recent]
                    escalations.append({
                        "date": sim_date,
                        "trigger": "csat_low_two_weeks",
                        "detail": (
                            f"session_csat below {CSAT_WATCH} for 2 consecutive weeks: "
                            f"{scores[0]:.2f}, {scores[1]:.2f}"
                        ),
                        "severity": "medium",
                    })

        return escalations

    # ── Narrative builders ─────────────────────────────────────────────────────

    def _build_narrative(
        self,
        consecutive: int,
        avg_csat: float | None,
        pass_rate: float,
        audit_records: list[dict],
        csat_summary: dict,
    ) -> tuple[list[str], list[str]]:
        """Build highlights and concerns lists for the monthly report."""
        highlights = []
        concerns = []

        # Consecutive passes
        if consecutive >= 8:
            highlights.append(
                f"{consecutive} consecutive passing weeks — product operating reliably"
            )
        elif consecutive >= 4:
            highlights.append(f"{consecutive} consecutive passing weeks")
        else:
            concerns.append(
                f"Only {consecutive} consecutive passing weeks — streak too short for customer readiness"
            )

        # CSAT
        if avg_csat is not None:
            if avg_csat >= 4.5:
                highlights.append(
                    f"Chat CSAT {avg_csat:.1f}/5.0 (4-week avg) — chatbot responses consistently excellent"
                )
            elif avg_csat >= 4.0:
                highlights.append(f"Chat CSAT {avg_csat:.1f}/5.0 (4-week avg) — good quality")
            elif avg_csat >= 3.5:
                concerns.append(
                    f"Chat CSAT {avg_csat:.1f}/5.0 (4-week avg) — below target of 4.0, monitor closely"
                )
            else:
                concerns.append(
                    f"Chat CSAT {avg_csat:.1f}/5.0 (4-week avg) — poor quality, chatbot improvement needed"
                )
        else:
            concerns.append("No CSAT data available — chat session not running or ANTHROPIC_API_KEY missing")

        # Pass rate
        if pass_rate == 1.0:
            highlights.append("100% pass rate over last 4 weeks")
        elif pass_rate >= 0.75:
            concerns.append(
                f"{pass_rate:.0%} pass rate over last 4 weeks — one or more failures detected"
            )
        else:
            concerns.append(
                f"{pass_rate:.0%} pass rate over last 4 weeks — serious reliability issue"
            )

        # Attack paths
        recent_paths = set()
        for r in audit_records:
            for c in r.get("checks", []):
                if c.get("name") == "all_attack_paths_present":
                    for p in c.get("found_paths", []):
                        recent_paths.add(p)
        if recent_paths:
            highlights.append(
                f"Attack paths detected consistently: {', '.join(sorted(recent_paths))}"
            )

        return highlights, concerns

    def _recommend_action(
        self,
        status: str,
        concerns: list[str],
        escalations: list[dict],
    ) -> str:
        if status == "green":
            return "No action required — product performing well for Lakewood USD"
        elif status == "amber":
            concern_summary = concerns[0] if concerns else "see concerns above"
            return (
                f"Monitor closely. Flag to engineering team: {concern_summary}. "
                f"Schedule check-in with district contact if status persists next month."
            )
        else:
            esc_triggers = [e["trigger"] for e in escalations]
            return (
                f"ESCALATE TO ENGINEERING. Critical issues: {', '.join(esc_triggers) if esc_triggers else 'health score critical'}. "
                f"Product not ready for real customer at this health level. "
                f"Do not onboard new districts until status returns to green."
            )

    # ── Data loaders ───────────────────────────────────────────────────────────

    def _load_passes(self) -> dict:
        if self._config.passes_file.exists():
            with open(self._config.passes_file) as f:
                return json.load(f)
        return {"consecutive": 0}

    def _load_recent_audits(self, weeks: int = 4) -> list[dict]:
        """Load the last N audit records from audit_log.jsonl."""
        audit_log = self._config.logs_dir / "audit_log.jsonl"
        if not audit_log.exists():
            return []
        records = []
        with open(audit_log) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return records[-weeks:]  # most recent N

    def _load_csat_summary(self) -> dict:
        summary_path = self._csat_dir / "monthly-summary.json"
        if not summary_path.exists():
            return {}
        with open(summary_path) as f:
            return json.load(f)

    def _load_escalations_this_month(self, month: str) -> list[dict]:
        """Load all escalations from this calendar month."""
        esc_log = self._cs_dir / "escalations.jsonl"
        if not esc_log.exists():
            return []
        results = []
        with open(esc_log) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    if rec.get("date", "").startswith(month):
                        results.append(rec)
                except json.JSONDecodeError:
                    continue
        return results

    def _compute_pass_rate(self, audit_records: list[dict]) -> float:
        if not audit_records:
            return 0.0
        passes = sum(1 for r in audit_records if r.get("result") == "PASS")
        return passes / len(audit_records)

    def _log_escalation(self, escalation: dict) -> None:
        esc_log = self._cs_dir / "escalations.jsonl"
        with open(esc_log, "a") as f:
            f.write(json.dumps(escalation) + "\n")
