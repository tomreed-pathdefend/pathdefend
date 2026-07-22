"""
AI Tenant runner — entry point for all operation modes.

Modes:
  weekly      Run one weekly cycle (upload + audit). Default.
  audit       Run audit only — reads from API, no upload needed.
  daily       Advance district state by one day without uploading.
  advance N   Advance district state by N days (accelerated mode).
  status      Show current state summary and consecutive passes.

Tenant selection:
  --tenant <slug>   Run for a specific tenant (default: lakewood)
  --all             Run for all registered tenants sequentially

Scheduled mode (production):
  python -m src.runner --schedule
  Runs weekly cycle every Monday at 09:00 (simulated school time).
  Runs daily engine every day at 00:01.

CLI examples:
  python -m src.runner weekly
  python -m src.runner weekly --tenant lakewood
  python -m src.runner weekly --all
  python -m src.runner audit --tenant lakewood
  python -m src.runner audit --all
  python -m src.runner advance 90 --tenant lakewood
  python -m src.runner status --all
  python -m src.runner --schedule
"""
import argparse
import json
import logging
import sys
from datetime import datetime, timedelta

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger(__name__)


def _load_config(slug: str):
    from src.config import TenantConfig
    config = TenantConfig(slug)
    config.activate()
    return config


def cmd_weekly(slug: str, _pm_reports: list | None = None) -> int:
    """Run one full weekly cycle: generate → upload → audit → chat → CSAT → PM analysis.

    Args:
        _pm_reports: If provided (list), append this tenant's PM report to it.
                     Used by the --all path to accumulate reports for the cross-tenant digest.
    """
    config = _load_config(slug)
    from src.agents.it_admin import ITAdminAgent
    from src.agents.auditor import AuditorAgent
    from src.agents.chat_session import ChatSessionAgent
    from src.agents.csat_scorer import CSATScorer
    from src.agents.cs_agent import CSAgent
    from src.agents.pm_agent import PMAgent
    from src.generators.district_state import load_state

    it_admin = ITAdminAgent(config)
    auditor = AuditorAgent(config)
    chat_agent = ChatSessionAgent(config)
    scorer = CSATScorer(config)
    cs = CSAgent(config)
    pm = PMAgent(config)

    logger.info(f"[Runner] Starting weekly cycle for tenant: {slug}")
    upload_summary = it_admin.run_daily_upload()
    sim_date = upload_summary.get("sim_date", datetime.utcnow().date().isoformat())
    audit_result = auditor.run_audit(sim_date)

    # ── Chat session + CSAT (Phase 1.5) ─────────────────────────────────────
    csat_record = None
    csat_status = "SKIP"
    try:
        logger.info(f"[Runner:{slug}] Starting chat session for {sim_date}")
        session_raw = chat_agent.run_session(sim_date)
        csat_record = scorer.score_session(session_raw)
        csat_status = csat_record.get("csat_status", "WARN")
    except Exception as exc:
        logger.error(f"[Runner:{slug}] Chat/CSAT pipeline failed: {exc}")
        csat_status = "WARN"

    # ── CS Agent: weekly escalation check ───────────────────────────────────
    cs_weekly = cs.run_weekly_check(sim_date, audit_result, csat_record)

    # ── CS Agent: monthly check-in (first Monday of month) ──────────────────
    cs_monthly = None
    if CSAgent.is_first_monday_of_month(sim_date):
        logger.info(f"[Runner:{slug}] First Monday of month — running CS monthly check-in")
        cs_monthly = cs.run_monthly_checkin(sim_date)

    # ── PM Agent: weekly product analysis ────────────────────────────────────
    pm_report = None
    try:
        logger.info(f"[Runner:{slug}] Starting PM analysis for {sim_date}")
        pm_report = pm.run_weekly_analysis(sim_date)
        if pm_report.get("backlog_items"):
            logger.info(
                f"[Runner:{slug}] PM identified {len(pm_report['backlog_items'])} backlog item(s)"
            )
    except Exception as exc:
        logger.error(f"[Runner:{slug}] PM analysis failed: {exc}")

    # Accumulate for cross-tenant digest (used by --all path)
    if _pm_reports is not None and pm_report is not None:
        _pm_reports.append((slug, pm_report))

    # ── Overall weekly result ────────────────────────────────────────────────
    audit_pass = audit_result["result"] == "PASS"
    csat_fail = csat_status == "FAIL"
    overall = "PASS" if (audit_pass and not csat_fail) else "FAIL"

    print(f"\n{'='*60}")
    print(f"Tenant:              {slug}")
    print(f"Audit result:        {audit_result['result']}")
    print(f"Chat CSAT:           {csat_record['session_csat'] if csat_record else 'n/a'} ({csat_status})")
    if cs_weekly.get("escalations"):
        print(f"CS escalations:      {len(cs_weekly['escalations'])} trigger(s) fired")
        for esc in cs_weekly["escalations"]:
            print(f"  [{esc['severity'].upper()}] {esc['trigger']}: {esc['detail']}")
    if cs_monthly:
        print(f"CS monthly health:   {cs_monthly['health_score']}/100 ({cs_monthly['status']})")
    if pm_report and pm_report.get("backlog_items"):
        print(f"PM backlog items:     {len(pm_report['backlog_items'])} new item(s)")
        for item in pm_report["backlog_items"][:3]:  # show top 3
            print(f"  [{item.get('priority','?')}] {item.get('title','?')}")
    print(f"Overall result:      {overall}")
    print(f"Consecutive passes:  {audit_result['consecutive_passes']}")
    if audit_result["failing_checks"]:
        print(f"Failing checks:      {', '.join(audit_result['failing_checks'])}")
    if csat_fail:
        print(f"CSAT failure:        session avg {csat_record['session_csat']:.1f} < 3.0 threshold")
    print(f"{'='*60}\n")

    return 0 if overall == "PASS" else 1


def cmd_audit(slug: str) -> int:
    """Run the auditor only — pure API read, no upload."""
    config = _load_config(slug)
    from src.agents.auditor import AuditorAgent
    from src.generators.district_state import load_state

    state = load_state(config)
    sim_date = state.sim_date

    auditor = AuditorAgent(config)
    audit_result = auditor.run_audit(sim_date)

    print(f"\n{'='*60}")
    print(f"Tenant:              {slug}")
    print(f"Sim date:            {sim_date}")
    print(f"Audit result:        {audit_result['result']}")
    print(f"Consecutive passes:  {audit_result['consecutive_passes']}")
    if audit_result["failing_checks"]:
        print(f"Failing checks:      {', '.join(audit_result['failing_checks'])}")
    for check in audit_result["checks"]:
        status = "✓" if check["result"] == "PASS" else "✗"
        print(f"  [{status}] L{check['layer']} {check['name']}: {check['detail']}")
    print(f"{'='*60}\n")

    return 0 if audit_result["result"] == "PASS" else 1


def cmd_daily(slug: str, sim_date: str | None = None) -> int:
    """Advance district by one simulated day."""
    config = _load_config(slug)
    from src.state_engine.daily_engine import DailyEngine

    engine = DailyEngine(config)
    events = engine.run(sim_date=sim_date)
    logger.info(f"[Runner:{slug}] Daily advance complete — {len(events)} events generated")
    for e in events:
        logger.info(f"  {e['type']}: {json.dumps({k:v for k,v in e.items() if k != 'type'})}")
    return 0


def cmd_advance(slug: str, days: int, start_date: str | None = None) -> int:
    """Advance district by N days — advances state and saves scan files locally.
    Does NOT upload to the backend; use the UI to upload the generated files."""
    config = _load_config(slug)
    from src.state_engine.daily_engine import DailyEngine
    from src.generators.district_state import load_state
    from src.agents.it_admin import ITAdminAgent

    engine = DailyEngine(config)
    it_admin = ITAdminAgent(config)
    state = load_state(config, start_date=start_date)
    current = state.sim_date

    logger.info(f"[Runner:{slug}] Advancing {days} days from {current} (local files only, no upload)")

    new_date = current
    for i in range(days):
        new_date = (
            datetime.fromisoformat(current) + timedelta(days=i + 1)
        ).date().isoformat()
        engine.run(sim_date=new_date)
        result = it_admin.generate_local_only()
        if (i + 1) % 30 == 0:
            logger.info(f"[Runner:{slug}] Day {i+1}/{days} ({new_date})")

    logger.info(f"[Runner:{slug}] Advance complete — sim_date={new_date}")
    return 0


def cmd_daily_scan(slug: str) -> int:
    """Advance district state by one day then upload scans. The single daily operation."""
    config = _load_config(slug)
    from src.state_engine.daily_engine import DailyEngine
    from src.agents.it_admin import ITAdminAgent

    engine = DailyEngine(config)
    events = engine.run()
    logger.info(f"[Runner:{slug}] State advanced — {len(events)} events")

    it_admin = ITAdminAgent(config)
    try:
        it_admin.run_daily_upload()
    except Exception as exc:
        logger.warning(f"[Runner:{slug}] Upload failed: {exc}")
        return 1
    return 0


def _run_daily_upload_silent(config) -> None:
    """Upload all scans for the current sim_date without running an audit."""
    from src.agents.it_admin import ITAdminAgent
    it_admin = ITAdminAgent(config)
    try:
        it_admin.run_daily_upload()
    except Exception as exc:
        logger.warning(f"[Runner:{config.slug}] Daily upload failed: {exc}")


def _run_weekly_silent(config) -> None:
    from src.agents.it_admin import ITAdminAgent
    from src.agents.auditor import AuditorAgent
    from src.agents.chat_session import ChatSessionAgent
    from src.agents.csat_scorer import CSATScorer
    it_admin = ITAdminAgent(config)
    auditor = AuditorAgent(config)
    summary = it_admin.run_daily_upload()
    sim_date = summary.get("sim_date", datetime.utcnow().date().isoformat())
    auditor.run_audit(sim_date)
    try:
        sim_date = summary.get("sim_date", datetime.utcnow().date().isoformat())
        session_raw = ChatSessionAgent(config).run_session(sim_date)
        CSATScorer(config).score_session(session_raw)
    except Exception as exc:
        logger.warning(f"[Runner:{config.slug}] Chat/CSAT skipped in accelerated mode: {exc}")


def cmd_status(slug: str) -> int:
    """Print current state summary."""
    config = _load_config(slug)
    from src.generators.district_state import load_state

    state = load_state(config)
    passes_data = {}
    if config.passes_file.exists():
        with open(config.passes_file) as f:
            passes_data = json.load(f)

    servers = state.all_servers
    endpoints = state.all_endpoints
    vulns = state.all_active_vulns
    users = state.all_staff_users

    print(f"\n{'='*60}")
    print(f"{config.tenant_name} — AI Tenant Status")
    print(f"{'='*60}")
    print(f"Slug:              {slug}")
    print(f"Sim date:          {state.sim_date}")
    print(f"Servers:           {len(servers)}")
    print(f"Windows endpoints: {len(endpoints)}")
    print(f"Active vulns:      {len(vulns)}")
    print(f"Staff users:       {len(users)}")
    print(f"Disabled users:    {len(state.disabled_users)}")
    print(f"Tool stack:        {', '.join(config.tool_stack)}")
    print(f"Consecutive passes: {passes_data.get('consecutive', 0)}")
    print(f"Last result:       {passes_data.get('last_result', 'never run')}")
    print(f"{'='*60}\n")
    return 0


def cmd_schedule(slugs: list[str]) -> int:
    """Start APScheduler for continuous operation of all specified tenants."""
    try:
        from apscheduler.schedulers.blocking import BlockingScheduler
    except ImportError:
        logger.error("APScheduler not installed. Run: pip install APScheduler")
        return 1

    scheduler = BlockingScheduler(timezone="America/Los_Angeles")

    for slug in slugs:
        # Daily: advance state + upload scans at 09:00
        scheduler.add_job(
            lambda s=slug: cmd_daily_scan(s),
            "cron", hour=9, minute=0,
            id=f"daily_scan_{slug}",
        )
        # Weekly audit every Monday at 09:05 (audit + chat + CSAT + PM)
        scheduler.add_job(
            lambda s=slug: cmd_weekly(s),
            "cron", day_of_week="mon", hour=9, minute=5,
            id=f"weekly_cycle_{slug}",
        )

    tenant_list = ", ".join(slugs)
    logger.info(f"[Runner] Scheduler started for tenants: {tenant_list} — daily scan @09:00, weekly audit Mon @09:05")
    try:
        scheduler.start()
    except KeyboardInterrupt:
        logger.info("[Runner] Scheduler stopped by user")
    return 0


def main() -> int:
    from src.config import list_tenants

    parser = argparse.ArgumentParser(
        description="PathDefend AI Tenant runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("command", nargs="?", default="weekly",
                        choices=["weekly", "audit", "daily", "advance", "status"],
                        help="Command to run (default: weekly)")
    parser.add_argument("days", nargs="?", type=int,
                        help="Number of days to advance (for 'advance' command)")
    parser.add_argument("--tenant", default="lakewood",
                        help="Tenant slug to operate on (default: lakewood)")
    parser.add_argument("--all", dest="all_tenants", action="store_true",
                        help="Run command for all registered tenants sequentially")
    parser.add_argument("--sim-date",
                        help="Override sim_date for 'daily' command (YYYY-MM-DD)")
    parser.add_argument("--start-date",
                        help="Initial sim_date for 'advance' when no state exists (YYYY-MM-DD)")
    parser.add_argument("--schedule", action="store_true",
                        help="Run in scheduled mode (APScheduler)")

    args = parser.parse_args()

    # Determine which tenants to operate on
    if args.all_tenants:
        slugs = list_tenants()
        if not slugs:
            logger.error("No tenant profiles found in tenants/")
            return 1
        logger.info(f"[Runner] Running for all tenants: {slugs}")
    else:
        slugs = [args.tenant]

    if args.schedule:
        return cmd_schedule(slugs)

    exit_code = 0
    # Collect PM reports across all tenants for cross-tenant digest (weekly --all only)
    pm_report_accumulator: list | None = [] if (args.all_tenants and args.command == "weekly") else None

    for slug in slugs:
        if args.command == "weekly":
            exit_code |= cmd_weekly(slug, _pm_reports=pm_report_accumulator)
        elif args.command == "audit":
            exit_code |= cmd_audit(slug)
        elif args.command == "daily":
            exit_code |= cmd_daily(slug, sim_date=args.sim_date)
        elif args.command == "advance":
            if not args.days:
                parser.error("'advance' requires a number of days, e.g.: advance 90")
            exit_code |= cmd_advance(slug, args.days, start_date=getattr(args, "start_date", None))
        elif args.command == "status":
            exit_code |= cmd_status(slug)

    # Cross-tenant PM digest (weekly --all only)
    if pm_report_accumulator:
        from src.agents.pm_agent import run_cross_tenant_digest
        from src.config import ROOT_DIR
        sim_date = datetime.utcnow().date().isoformat()
        digest_dir = ROOT_DIR / "logs" / "pm-digest"
        digest_slugs = [r[0] for r in pm_report_accumulator]
        digest_reports = [r[1] for r in pm_report_accumulator]
        digest = run_cross_tenant_digest(sim_date, digest_reports, digest_slugs, digest_dir)
        if not digest.get("error"):
            print(f"\n{'='*60}")
            print(f"PM Cross-Tenant Digest — {sim_date}")
            print(f"Tenants analyzed:  {digest['tenants_analyzed']}")
            print(f"Recurring themes:  {len(digest.get('recurring_themes', []))}")
            print(f"Top backlog items: {len(digest.get('top_backlog_items', []))}")
            for item in digest.get("top_backlog_items", [])[:5]:
                tenants = ", ".join(item.get("source_tenants", []))
                print(f"  [{item.get('priority','?')}] {item.get('title','?')} (from: {tenants})")
            print(f"Written to: {digest_dir / sim_date}.json")
            print(f"{'='*60}\n")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
