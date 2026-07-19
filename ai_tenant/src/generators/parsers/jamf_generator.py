"""
Generate Jamf Pro computer inventory CSV from district state.

Output headers match JamfParser.DETECT_HEADERS (lowercase detection):
  UDID, Serial Number, Computer Name, Device Name, Model,
  OS Version, Operating System, Last Check-in, Managed

Represents Mac endpoints managed via Jamf Pro (teacher MacBooks, staff Macs).
Chromebooks and Windows endpoints are covered by CrowdStrike — Jamf covers
the Mac fleet only.

Approximately 35% of staff users are assigned MacBooks (deterministic from
user index). This produces ~200 Mac records for a 600-user district.

CRITICAL: All Jamf-managed devices are macOS endpoints (NodeType.endpoint).
Unmanaged devices get Severity.high in the parser — keep all as managed=True.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng, recent_logon


_MAC_OS_VERSIONS = [
    ("macOS 14.4.1", "Sonoma"),
    ("macOS 14.3.1", "Sonoma"),
    ("macOS 13.6.6", "Ventura"),
    ("macOS 13.5.2", "Ventura"),
    ("macOS 12.7.4", "Monterey"),
]

_MAC_MODELS = [
    "MacBook Pro (14-inch, 2023)",
    "MacBook Pro (13-inch, 2022)",
    "MacBook Air (M2, 2022)",
    "MacBook Air (M1, 2020)",
    "MacBook Pro (16-inch, 2021)",
]


def generate(state: DistrictState) -> str:
    """Return Jamf computer inventory CSV for Mac-using staff."""
    rng = seeded_rng(state.sim_date, "jamf")
    headers = [
        "UDID", "Serial Number", "Computer Name", "Device Name",
        "Model", "OS Version", "Operating System", "Last Check-in", "Managed",
    ]
    rows = []

    staff = state.all_staff_users
    # Deterministic: every 3rd staff member has a Mac (roughly 35%)
    mac_users = [u for i, u in enumerate(staff) if i % 3 == 0]

    for user in mac_users:
        sam = user.get("sam", "")
        if not sam:
            continue
        # Deterministic UDID from sam hash
        uid_hash = abs(hash(sam)) % 0xFFFFFFFFFFFF
        udid = f"{uid_hash:012X}"
        udid_formatted = "-".join([udid[:8], udid[8:12], udid[12:]])
        serial = f"C02{abs(hash(sam)) % 10000:04X}XXXXX"[:12]
        computer_name = f"MACBOOK-{sam.upper()}"
        os_idx = abs(hash(sam)) % len(_MAC_OS_VERSIONS)
        os_version, os_name = _MAC_OS_VERSIONS[os_idx]
        model = _MAC_MODELS[abs(hash(sam)) % len(_MAC_MODELS)]
        last_checkin = recent_logon(state.sim_date, 3, rng)

        rows.append([
            udid_formatted,
            serial,
            computer_name,
            computer_name,
            model,
            os_version,
            f"macOS {os_name}",
            last_checkin,
            "true",
        ])

    return to_csv(headers, rows)
