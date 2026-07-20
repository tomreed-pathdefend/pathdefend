"""
Generate Azure AD (Entra ID) user export CSV from district state.

Output headers match AzureADParser.DETECT_HEADERS:
  User principal name, Display name, User type, Account enabled, Last sign-in

All active staff, permanent accounts, and disabled users are included.
Service accounts (svc.*) appear as "Member" with system-like last sign-in times.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng, recent_logon, stale_logon


def generate(state: DistrictState) -> str:
    """Return Azure AD user export CSV for current district state."""
    rng = seeded_rng(state.sim_date, "azure_ad")

    headers = [
        "User principal name", "Display name", "User type",
        "Account enabled", "Last sign-in",
    ]
    rows = []

    seen_upns: set[str] = set()

    def _add_user(user: dict, enabled: bool = True):
        upn = user.get("email", "")
        if not upn or upn in seen_upns:
            return
        seen_upns.add(upn)

        display = user.get("display", "")
        sam = user.get("sam", "")

        # Service accounts get a service-hours last sign-in (any time of day)
        is_svc = sam.startswith("svc.") or "service" in display.lower()
        if is_svc:
            last_signin = recent_logon(state.sim_date, 1, rng)
            user_type = "Member"
        elif not enabled:
            last_signin = stale_logon(state.sim_date, rng)
            user_type = "Member"
        elif rng.random() < 0.02:
            # ~2% of active accounts are Guest (external contractors, parent volunteers)
            last_signin = recent_logon(state.sim_date, 14, rng)
            user_type = "Guest"
        else:
            last_signin = recent_logon(state.sim_date, 7, rng)
            user_type = "Member"

        rows.append([
            upn,
            display,
            user_type,
            "True" if enabled else "False",
            last_signin,
        ])

    # Permanent users (always present — admins, service accounts, leadership)
    for user in state.users["permanent"]:
        _add_user(user, enabled=user.get("enabled", True))

    # Active staff users
    for user in state.all_staff_users:
        if not user.get("permanent"):
            _add_user(user, enabled=user.get("enabled", True))

    # Disabled/offboarded users (Account enabled = False, stale sign-in)
    for user in state.disabled_users:
        _add_user(user, enabled=False)

    return to_csv(headers, rows)
