#!/usr/bin/env python3
"""
PathDefend Collector — main entry point.

Usage:
  python collect.py --test          Test all enabled tool connections
  python collect.py --once          Collect and upload all enabled tools now
  python collect.py --once --tool defender_endpoint   One tool only
  python collect.py --dry-run       Collect but do not upload
  python collect.py --version       Print version and exit

See docs/collector-user-manual.md for setup instructions.
"""

from __future__ import annotations
import argparse
import logging
import sys
import time
from datetime import date
from pathlib import Path

import yaml

from tools.base import CollectionResult, ToolError
from upload import upload_one, test_api, UploadError

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Tool registry — upload order matters (assets before edges)
# ---------------------------------------------------------------------------
# Each entry: (config_key, tool_class, enabled_by_default)
_TOOL_ORDER = [
    "defender_endpoint",
    "active_directory",
    "tenable",
    "cisco_meraki",
    "google_workspace",
    "crowdstrike",
    "fortigate",
    "sentinelone",
    "qualys",
]


def _load_tool(slug: str, tool_cfg: dict):
    """Import and instantiate the tool class for a given slug."""
    import importlib
    mod = importlib.import_module(f"tools.{slug}")
    # Each module exposes exactly one class named with title-case slug
    class_map = {
        "defender_endpoint": "DefenderEndpointTool",
        "active_directory":  "ActiveDirectoryTool",
        "tenable":           "TenableTool",
        "cisco_meraki":      "CiscoMerakiTool",
        "google_workspace":  "GoogleWorkspaceTool",
        "crowdstrike":       "CrowdStrikeTool",
        "fortigate":         "FortiGateTool",
        "sentinelone":       "SentinelOneTool",
        "qualys":            "QualysTool",
    }
    cls_name = class_map.get(slug)
    if not cls_name:
        raise ValueError(f"Unknown tool slug: {slug}")
    cls = getattr(mod, cls_name)
    return cls(tool_cfg)


# ---------------------------------------------------------------------------
# Config loading and validation
# ---------------------------------------------------------------------------

def load_config(config_path: Path) -> dict:
    if not config_path.exists():
        print(f"ERROR: Config file not found: {config_path}")
        print("Copy config.example.yaml to config.yaml and fill in your credentials.")
        sys.exit(2)

    with config_path.open("r") as f:
        cfg = yaml.safe_load(f)

    errors = _validate_config(cfg)
    if errors:
        print("ERROR: Invalid config.yaml:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(2)

    return cfg


def _validate_config(cfg: dict) -> list[str]:
    errors = []
    pd = cfg.get("pathdefend", {})

    api_key = pd.get("api_key", "")
    if not api_key:
        errors.append("pathdefend.api_key is required")
    elif not (api_key.startswith("pd_live_") or api_key.startswith("pd_test_")):
        errors.append(
            "pathdefend.api_key must start with 'pd_live_' or 'pd_test_'. "
            "Generate one from PathDefend Settings → API Keys."
        )

    if not pd.get("url", ""):
        errors.append("pathdefend.url is required")

    sched = cfg.get("schedule", {})
    hour = sched.get("hour")
    if hour is None:
        errors.append("schedule.hour is required (integer 0-23)")
    elif not isinstance(hour, int) or not (0 <= hour <= 23):
        errors.append("schedule.hour must be an integer between 0 and 23")

    if not sched.get("timezone", ""):
        errors.append("schedule.timezone is required (e.g. 'America/Los_Angeles')")

    # Per-tool validation
    tools = cfg.get("tools", {})
    required_fields: dict[str, list[str]] = {
        "defender_endpoint": ["tenant_id", "client_id", "client_secret"],
        "tenable":           ["access_key", "secret_key"],
        "cisco_meraki":      ["api_key", "network_id"],
        "google_workspace":  ["service_account_json", "admin_email"],
        "crowdstrike":       ["client_id", "client_secret"],
        "fortigate":         ["host", "api_token"],
        "sentinelone":       ["url", "api_token"],
        "qualys":            ["url", "username", "password"],
    }

    for slug, fields in required_fields.items():
        tool_cfg = tools.get(slug, {})
        if not tool_cfg.get("enabled", False):
            continue
        for field in fields:
            if not tool_cfg.get(field, ""):
                errors.append(
                    f"tools.{slug}.{field} is required when {slug} is enabled"
                )

    return errors


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def setup_logging(logs_dir: Path) -> None:
    logs_dir.mkdir(parents=True, exist_ok=True)
    today = date.today().isoformat()
    log_file = logs_dir / f"collector-{today}.log"

    fmt = "%(asctime)s %(levelname)-5s %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S"

    handlers: list[logging.Handler] = [
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(log_file, encoding="utf-8"),
    ]

    logging.basicConfig(level=logging.INFO, format=fmt, datefmt=datefmt, handlers=handlers)

    # Suppress noisy third-party loggers
    for noisy in ("googleapiclient", "urllib3", "requests"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    # Prune logs older than 30 days
    _prune_logs(logs_dir, keep_days=30)


def _prune_logs(logs_dir: Path, keep_days: int) -> None:
    cutoff = date.today().toordinal() - keep_days
    for f in logs_dir.glob("collector-*.log"):
        try:
            file_date = date.fromisoformat(f.stem.replace("collector-", ""))
            if file_date.toordinal() < cutoff:
                f.unlink()
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# --test command
# ---------------------------------------------------------------------------

_WIDTH = 20

def cmd_test(cfg: dict) -> int:
    pd_cfg = cfg.get("pathdefend", {})
    api_url = pd_cfg.get("url", "").rstrip("/")
    api_key = pd_cfg.get("api_key", "")

    tools_cfg = cfg.get("tools", {})

    print(f"\nPathDefend Collector v{__version__} — Connection Test")
    print("━" * 50)
    print()

    any_fail = False
    for slug in _TOOL_ORDER:
        tool_cfg = tools_cfg.get(slug, {})
        if not tool_cfg.get("enabled", False):
            label = slug.ljust(_WIDTH)
            print(f"[SKIP] {label} — disabled in config")
            continue

        try:
            tool = _load_tool(slug, tool_cfg)
            ok, msg = tool.test()
        except Exception as exc:
            ok, msg = False, str(exc)

        label = slug.ljust(_WIDTH)
        status = "[OK]  " if ok else "[FAIL]"
        print(f"{status} {label} — {msg}")
        if not ok:
            any_fail = True

    # PathDefend API check
    print()
    ok, msg = test_api(api_url, api_key)
    label = "PathDefend API".ljust(_WIDTH)
    status = "[OK]  " if ok else "[FAIL]"
    print(f"{status} {label} — {msg}")
    if not ok:
        any_fail = True

    print()
    if any_fail:
        print("Result: Some checks failed. Fix the issues above before installing the scheduler.")
        return 1
    else:
        print("Result: All checks passed. Run '--once' to upload now, then install the scheduler.")
        return 0


# ---------------------------------------------------------------------------
# --once command (collect + upload)
# ---------------------------------------------------------------------------

def cmd_once(cfg: dict, only_tool: str | None = None, dry_run: bool = False) -> int:
    pd_cfg = cfg.get("pathdefend", {})
    api_url = pd_cfg.get("url", "").rstrip("/")
    api_key = pd_cfg.get("api_key", "")
    timeout = int(pd_cfg.get("upload_timeout", 300))

    tools_cfg = cfg.get("tools", {})
    failed_dir = Path("failed")

    logger = logging.getLogger("pathdefend.collector")
    logger.info(f"Starting PathDefend Collector v{__version__}")

    if dry_run:
        logger.info("DRY RUN — data will be collected but not uploaded")

    t_start = time.monotonic()

    # Build list of tools to run
    slugs_to_run = []
    for slug in _TOOL_ORDER:
        if only_tool and slug != only_tool:
            continue
        tool_cfg = tools_cfg.get(slug, {})
        if not tool_cfg.get("enabled", False):
            continue
        slugs_to_run.append(slug)

    if not slugs_to_run:
        logger.warning("No enabled tools found. Check config.yaml.")
        return 1

    collected: list[CollectionResult] = []
    tool_fails = 0

    # Collection phase
    for slug in slugs_to_run:
        tool_cfg = tools_cfg.get(slug, {})
        t0 = time.monotonic()
        try:
            tool = _load_tool(slug, tool_cfg)
            results = tool.collect()
            elapsed = time.monotonic() - t0
            for r in results:
                logger.info(
                    f"[{slug}] Collected {r.row_count} records "
                    f"({r.upload_name}) in {elapsed:.1f}s"
                )
            collected.extend(results)
        except ToolError as exc:
            elapsed = time.monotonic() - t0
            logger.error(f"[{slug}] FAILED in {elapsed:.1f}s: {exc}")
            tool_fails += 1
        except Exception as exc:
            elapsed = time.monotonic() - t0
            logger.error(f"[{slug}] Unexpected error in {elapsed:.1f}s: {exc}", exc_info=True)
            tool_fails += 1

    if not collected:
        logger.error("No data collected — nothing to upload")
        return 1

    if dry_run:
        logger.info(f"DRY RUN complete. Would upload {len(collected)} file(s):")
        for r in collected:
            logger.info(f"  {r.parser_slug}: {r.row_count} rows ({r.content_type})")
        return 0

    # Upload phase
    upload_ok = 0
    upload_fail = 0
    today = date.today().isoformat()

    for r in collected:
        name = f"{r.upload_name} — {today}"
        t0 = time.monotonic()
        try:
            scan_id = upload_one(
                api_url=api_url,
                api_key=api_key,
                name=name,
                parser_slug=r.parser_slug,
                content=r.content,
                content_type=r.content_type,
                timeout=timeout,
                failed_dir=failed_dir,
            )
            elapsed = time.monotonic() - t0
            logger.info(
                f"[upload] {r.parser_slug} → scan_id={scan_id} "
                f"(completed in {elapsed:.1f}s)"
            )
            upload_ok += 1
        except UploadError as exc:
            elapsed = time.monotonic() - t0
            logger.error(f"[upload] {r.parser_slug} FAILED in {elapsed:.1f}s: {exc}")
            upload_fail += 1

    total_elapsed = time.monotonic() - t_start
    total_tools = len(slugs_to_run)
    collected_count = len(slugs_to_run) - tool_fails

    logger.info(
        f"Collector complete. "
        f"{collected_count}/{total_tools} tools collected, "
        f"{upload_ok}/{len(collected)} uploads succeeded. "
        f"Total time: {total_elapsed:.0f}s"
    )

    return 0 if (tool_fails == 0 and upload_fail == 0) else 1


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description=f"PathDefend Collector v{__version__}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python collect.py --test                          Test all connections
  python collect.py --once                          Collect and upload all tools
  python collect.py --once --tool cisco_meraki      One tool only
  python collect.py --dry-run                       Collect but do not upload
  python collect.py --config /etc/pd/config.yaml    Use alternate config path
""",
    )
    parser.add_argument("--test", action="store_true", help="Test tool connections")
    parser.add_argument("--once", action="store_true", help="Collect and upload now")
    parser.add_argument("--dry-run", action="store_true", help="Collect without uploading")
    parser.add_argument("--tool", metavar="SLUG", help="Only run this tool (use with --once)")
    parser.add_argument("--config", metavar="PATH", default="config.yaml", help="Config file path")
    parser.add_argument("--version", action="version", version=f"PathDefend Collector {__version__}")

    args = parser.parse_args()

    if not args.test and not args.once and not args.dry_run:
        parser.print_help()
        sys.exit(0)

    config_path = Path(args.config)
    cfg = load_config(config_path)

    logs_dir = Path("logs")
    setup_logging(logs_dir)

    if args.test:
        sys.exit(cmd_test(cfg))
    elif args.once or args.dry_run:
        if args.tool and args.tool not in _TOOL_ORDER:
            print(f"ERROR: Unknown tool slug '{args.tool}'")
            print(f"Valid slugs: {', '.join(_TOOL_ORDER)}")
            sys.exit(2)
        sys.exit(cmd_once(cfg, only_tool=args.tool, dry_run=args.dry_run))


if __name__ == "__main__":
    main()
