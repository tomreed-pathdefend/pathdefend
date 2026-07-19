"""
Generate Okta user export CSV from district state.

Output headers match OktaParser.DETECT_HEADERS:
  Login, First Name, Last Name, Email, Status, User type, MFA enrolled

CRITICAL: Permanent users (IT Admins) must always be present.
High-value accounts (District Leadership, Domain Admins) without MFA
represent privileged identity risk used by attack path analysis.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng


def generate(state: DistrictState) -> str:
    """Return Okta user export CSV."""
    rng = seeded_rng(state.sim_date, "okta")
    headers = [
        "Login", "First Name", "Last Name", "Email",
        "Status", "User type", "MFA enrolled",
    ]
    rows = []
    seen_emails: set[str] = set()

    def _add_user(email: str, display: str, groups: list, enabled: bool):
        if not email or email in seen_emails:
            return
        seen_emails.add(email)
        parts = display.split(" ", 1)
        first = parts[0] if parts else ""
        last = parts[1] if len(parts) > 1 else ""
        is_admin = any(
            g.lower() in ("it-admins", "it-staff", "domain admins", "service-accounts")
            for g in groups
        )
        # Determine user type
        if any("leadership" in g.lower() or "admin" in g.lower() for g in groups):
            user_type = "SUPER_ADMIN" if is_admin else "ORG_ADMIN"
        else:
            user_type = "STANDARD_USER"
        # IT staff always have MFA; others ~70% enrolled
        mfa = "TRUE" if is_admin else ("TRUE" if rng.random() < 0.70 else "FALSE")
        status = "ACTIVE" if enabled else "DEPROVISIONED"
        rows.append([email, first, last, email, status, user_type, mfa])

    # All active staff users (permanent + organic)
    for user in state.all_staff_users:
        email = user.get("email", "")
        _add_user(email, user.get("display", ""), user.get("groups", []), user.get("enabled", True))

    # Disabled users (DEPROVISIONED in Okta)
    for user in state.disabled_users:
        email = user.get("email", "")
        _add_user(email, user.get("display", ""), user.get("groups", []), False)

    return to_csv(headers, rows)
