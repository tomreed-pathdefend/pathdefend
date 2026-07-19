"""
Generate Google Chrome Management Console CSV from district state.

Output headers match ChromeManagementParser.DETECT_HEADERS:
  Device ID, Serial Number, Status, Last Sync, Chrome OS Version,
  Annotated User, Org Unit Path

Each row is one Chromebook enrolled in the district's Google Workspace domain.
The 1,400 Chromebooks in district state are all included — this is the only
source of truth for student devices in PathDefend.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng, recent_logon


def generate(state: DistrictState) -> str:
    """Return Chrome Management CSV string representing current Chromebook inventory."""
    rng = seeded_rng(state.sim_date, "chrome_management")

    headers = [
        "Device ID", "Serial Number", "Status", "Last Sync",
        "Chrome OS Version", "Annotated User", "Org Unit Path",
        "Annotated Location", "Model",
    ]
    rows = []

    for cb in state.all_chromebooks:
        # Most Chromebooks sync daily; a small fraction are stale (offline, lost)
        if rng.random() < 0.04:
            last_sync = recent_logon(state.sim_date, 45, rng)   # stale
            status = "DISABLED" if rng.random() < 0.3 else "ACTIVE"
        else:
            last_sync = recent_logon(state.sim_date, 3, rng)
            status = "ACTIVE"

        rows.append([
            cb["id"],
            cb["serial"],
            status,
            last_sync,
            cb.get("os_version", "108.0.5359.128"),
            cb.get("user", ""),
            cb.get("org_unit", "/Students"),
            cb.get("location", ""),
            cb.get("model", "Acer Chromebook 314"),
        ])

    return to_csv(headers, rows)
