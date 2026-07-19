"""
Shared utilities for all data generators.
All random generation is seeded for determinism — same sim_date = same base data.
"""
import random
import hashlib
from datetime import datetime, timedelta

# ── Tenant configuration (set by TenantConfig.activate() via configure()) ─────
_domain = "lusd.local"
_student_domain = "lusd.edu"
_zones: dict = {
    "staff": "10.1", "student": "10.2", "dmz": "10.3",
    "server": "10.4", "iot": "10.5", "mgmt": "10.0",
}


def configure(config) -> None:
    """
    Inject tenant-specific domain and zone values.
    Called by TenantConfig.activate() before any generation runs.
    """
    global _domain, _student_domain, _zones
    _domain = config.domain
    _student_domain = config.student_domain
    _zones = config._data["network_zones"]


# Lazy accessors — always reflect the currently active tenant
def _d() -> str: return _domain
def _sd() -> str: return _student_domain
def _z(zone: str) -> str: return _zones.get(zone, "10.0")

# Legacy names kept for any code that imported them directly
DISTRICT_DOMAIN: str = _domain
STUDENT_DOMAIN: str = _student_domain
ZONE_STAFF = _zones["staff"]
ZONE_STUDENT = _zones["student"]
ZONE_DMZ = _zones["dmz"]
ZONE_SERVER = _zones["server"]
ZONE_IOT = _zones["iot"]


def seeded_rng(sim_date: str, salt: str = "") -> random.Random:
    """Return a seeded Random instance for deterministic generation."""
    seed_str = f"{sim_date}-{salt}"
    seed_int = int(hashlib.md5(seed_str.encode()).hexdigest(), 16) % (2**32)
    return random.Random(seed_int)


# ── IP address helpers ─────────────────────────────────────────────────────────

def staff_ip(n: int) -> str:
    """10.1.x.x — staff VLAN"""
    return f"{_z('staff')}.{(n // 254) + 1}.{(n % 254) + 1}"

def student_ip(n: int) -> str:
    """10.2.x.x — student VLAN"""
    return f"{_z('student')}.{(n // 254) + 1}.{(n % 254) + 1}"

def server_ip(n: int) -> str:
    """10.4.0.x — server VLAN"""
    return f"{_z('server')}.0.{n + 10}"

def dmz_ip(n: int) -> str:
    """10.3.0.x — DMZ"""
    return f"{_z('dmz')}.0.{n + 10}"

def iot_ip(n: int) -> str:
    """10.5.0.x — IoT VLAN"""
    return f"{_z('iot')}.0.{n + 10}"

def external_ip(rng: random.Random) -> str:
    """Random public IP for internet-facing assets."""
    return f"203.0.113.{rng.randint(1, 254)}"


# ── MAC address ───────────────────────────────────────────────────────────────

def mac_address(n: int) -> str:
    """Stable MAC from a device number. Prefix 00:50:56 = VMware (realistic)."""
    b1 = (n >> 16) & 0xFF
    b2 = (n >> 8) & 0xFF
    b3 = n & 0xFF
    return f"00:50:56:{b1:02X}:{b2:02X}:{b3:02X}"


# ── Hostname helpers ───────────────────────────────────────────────────────────

def win_endpoint_hostname(n: int) -> str:
    return f"WIN-STAFF-{n:03d}"

def win_endpoint_fqdn(n: int) -> str:
    return f"win-staff-{n:03d}.{_d()}"

def server_hostname(name: str) -> str:
    return name

def server_fqdn(name: str) -> str:
    return f"{name}.{_d()}"

def chromebook_device_id(n: int) -> str:
    return f"chrome-{n:04d}"

def chromebook_serial(n: int) -> str:
    return f"5CD{n:07d}"


# ── User helpers ──────────────────────────────────────────────────────────────

# Deterministic first/last name pools
_FIRST_NAMES = [
    "James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda",
    "William", "Barbara", "David", "Elizabeth", "Richard", "Susan", "Joseph", "Jessica",
    "Thomas", "Sarah", "Charles", "Karen", "Christopher", "Lisa", "Daniel", "Nancy",
    "Matthew", "Betty", "Anthony", "Margaret", "Mark", "Sandra", "Donald", "Ashley",
    "Steven", "Dorothy", "Paul", "Kimberly", "Andrew", "Emily", "Kenneth", "Donna",
    "Kevin", "Michelle", "Brian", "Carol", "George", "Amanda", "Timothy", "Melissa",
    "Ronald", "Deborah", "Edward", "Stephanie", "Jason", "Rebecca", "Jeffrey", "Sharon",
    "Ryan", "Laura", "Jacob", "Cynthia", "Gary", "Kathleen", "Nicholas", "Amy",
    "Eric", "Angela", "Jonathan", "Shirley", "Stephen", "Anna", "Larry", "Brenda",
    "Justin", "Pamela", "Scott", "Emma", "Brandon", "Nicole", "Benjamin", "Helen",
    "Samuel", "Samantha", "Raymond", "Katherine", "Gregory", "Christine", "Frank", "Debra",
    "Alexander", "Rachel", "Patrick", "Carolyn", "Jack", "Janet", "Dennis", "Catherine",
    "Jerry", "Maria", "Tyler", "Heather", "Aaron", "Diane", "Jose", "Julie",
]

_LAST_NAMES = [
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
    "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson",
    "Thomas", "Taylor", "Moore", "Jackson", "Martin", "Lee", "Perez", "Thompson",
    "White", "Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson", "Walker",
    "Young", "Allen", "King", "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores",
    "Green", "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
    "Carter", "Roberts", "Turner", "Phillips", "Evans", "Parker", "Edwards", "Collins",
    "Stewart", "Morris", "Morales", "Murphy", "Cook", "Rogers", "Gutierrez", "Ortiz",
    "Morgan", "Cooper", "Peterson", "Bailey", "Reed", "Kelly", "Howard", "Ramos",
    "Kim", "Cox", "Ward", "Richardson", "Watson", "Brooks", "Chavez", "Wood", "James",
]

def staff_name(n: int) -> tuple[str, str]:
    """Return (first, last) name for staff member n. Deterministic."""
    first = _FIRST_NAMES[n % len(_FIRST_NAMES)]
    last = _LAST_NAMES[(n * 7 + 13) % len(_LAST_NAMES)]
    return first, last

def staff_username(n: int) -> str:
    first, last = staff_name(n)
    return f"{first[0].lower()}{last.lower()}"

def staff_email(n: int) -> str:
    return f"{staff_username(n)}@{_sd()}"

def staff_displayname(n: int) -> str:
    first, last = staff_name(n)
    return f"{first} {last}"


# ── Timestamp helpers ──────────────────────────────────────────────────────────

def school_day_timestamp(sim_date: str, rng: random.Random) -> str:
    """Random timestamp during school hours on sim_date (7am-5pm weekday)."""
    base = datetime.fromisoformat(sim_date)
    hour = rng.randint(7, 16)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    ts = base.replace(hour=hour, minute=minute, second=second)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")

def recent_logon(sim_date: str, days_back: int, rng: random.Random) -> str:
    """Random logon timestamp within the last N days."""
    base = datetime.fromisoformat(sim_date)
    delta = timedelta(days=rng.randint(0, days_back), hours=rng.randint(0, 23))
    ts = base - delta
    return ts.strftime("%Y-%m-%d %H:%M:%S")

def stale_logon(sim_date: str, rng: random.Random) -> str:
    """Logon timestamp >90 days ago (stale account)."""
    base = datetime.fromisoformat(sim_date)
    delta = timedelta(days=rng.randint(91, 365))
    ts = base - delta
    return ts.strftime("%Y-%m-%d %H:%M:%S")


# ── CSV helpers ───────────────────────────────────────────────────────────────

def to_csv(headers: list[str], rows: list[list]) -> str:
    """Build a CSV string from headers and rows."""
    lines = [",".join(str(h) for h in headers)]
    for row in rows:
        lines.append(",".join(_csv_escape(str(v)) for v in row))
    return "\n".join(lines) + "\n"

def _csv_escape(val: str) -> str:
    """Wrap in quotes if value contains comma, quote, or newline."""
    if "," in val or '"' in val or "\n" in val:
        return '"' + val.replace('"', '""') + '"'
    return val
