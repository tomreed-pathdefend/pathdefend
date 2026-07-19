"""
AI Tenant configuration.

TenantConfig(slug) loads per-tenant settings from tenants/{slug}/profile.json
and per-tenant credentials from environment variables.

Shared (non-tenant-specific) settings are read from env vars directly.

Usage:
    from src.config import TenantConfig, list_tenants
    config = TenantConfig("lakewood")
    config.activate()   # sets module-level globals for legacy imports
"""
import json
import os
from pathlib import Path

from dotenv import load_dotenv

# Load .env from project root (ai_tenant/.env)
load_dotenv(Path(__file__).parent.parent / ".env")

# ── Paths ──────────────────────────────────────────────────────────────────────
ROOT_DIR = Path(__file__).parent.parent
TENANTS_DIR = ROOT_DIR / "tenants"

# ── Shared settings (not per-tenant) ──────────────────────────────────────────
BACKEND_URL = os.environ.get("AI_TENANT_BACKEND_URL", "https://api.pathdefend.com")
COGNITO_REGION = os.environ.get("AI_TENANT_COGNITO_REGION", "us-west-2")
COGNITO_CLIENT_ID = os.environ.get("AI_TENANT_COGNITO_CLIENT_ID", "")
COGNITO_USER_POOL_ID = os.environ.get("AI_TENANT_COGNITO_USER_POOL_ID", "")
PROVISION_SECRET = os.environ.get("AI_TENANT_PROVISION_SECRET", "")
UPLOAD_TIMEOUT_SECONDS = int(os.environ.get("AI_TENANT_UPLOAD_TIMEOUT", "120"))
NEO4J_URI = os.environ.get("AI_TENANT_NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.environ.get("AI_TENANT_NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("AI_TENANT_NEO4J_PASSWORD", "")


class TenantConfig:
    """
    All configuration for one AI tenant district.
    Loaded from tenants/{slug}/profile.json + environment variables.
    """

    def __init__(self, slug: str):
        self.slug = slug
        profile_path = TENANTS_DIR / slug / "profile.json"
        if not profile_path.exists():
            raise FileNotFoundError(
                f"No profile found for tenant '{slug}'. "
                f"Expected: {profile_path}"
            )
        with open(profile_path) as f:
            self._data = json.load(f)

        # Credentials — env var prefix is AI_TENANT_{SLUG}_
        env = f"AI_TENANT_{slug.upper()}_"
        self.it_admin_email: str = os.environ.get(
            f"{env}IT_ADMIN_EMAIL", self._data.get("it_admin_email", "")
        )
        self.it_admin_password: str = os.environ.get(f"{env}IT_ADMIN_PASSWORD", "")
        self.cto_email: str = os.environ.get(
            f"{env}CTO_EMAIL", self._data.get("cto_email", "")
        )
        self.cto_password: str = os.environ.get(f"{env}CTO_PASSWORD", "")

    # ── Identity ───────────────────────────────────────────────────────────────

    @property
    def tenant_id(self) -> str:
        return self._data["tenant_id"]

    @property
    def tenant_name(self) -> str:
        return self._data["tenant_name"]

    @property
    def domain(self) -> str:
        return self._data["domain"]

    @property
    def student_domain(self) -> str:
        return self._data["student_domain"]

    # ── Network zones ──────────────────────────────────────────────────────────

    @property
    def zone_staff(self) -> str:
        return self._data["network_zones"]["staff"]

    @property
    def zone_student(self) -> str:
        return self._data["network_zones"]["student"]

    @property
    def zone_dmz(self) -> str:
        return self._data["network_zones"]["dmz"]

    @property
    def zone_server(self) -> str:
        return self._data["network_zones"]["server"]

    @property
    def zone_iot(self) -> str:
        return self._data["network_zones"]["iot"]

    @property
    def zone_mgmt(self) -> str:
        return self._data["network_zones"]["mgmt"]

    # ── Paths (derived from slug) ──────────────────────────────────────────────

    @property
    def tenant_dir(self) -> Path:
        return TENANTS_DIR / self.slug

    @property
    def state_dir(self) -> Path:
        return self.tenant_dir / "district_state"

    @property
    def state_file(self) -> Path:
        return self.state_dir / "current.json"

    @property
    def changelog_dir(self) -> Path:
        return self.state_dir / "changelog"

    @property
    def logs_dir(self) -> Path:
        return self.tenant_dir / "logs"

    @property
    def passes_file(self) -> Path:
        return self.logs_dir / "consecutive_passes.json"

    # ── District data ──────────────────────────────────────────────────────────

    @property
    def initial_counts(self) -> dict:
        return self._data["initial_counts"]

    @property
    def tool_stack(self) -> list[str]:
        return self._data["tool_stack"]

    @property
    def expected_attack_paths(self) -> list[str]:
        return self._data["expected_attack_paths"]

    @property
    def permanent_servers(self) -> list[dict]:
        return self._data["permanent_servers"]

    @property
    def permanent_vulnerabilities(self) -> list[dict]:
        return self._data["permanent_vulnerabilities"]

    @property
    def permanent_users(self) -> list[dict]:
        return self._data["permanent_users"]

    @property
    def chat_questions(self) -> list[list[str]] | None:
        """
        Optional persona-specific question rotation from profile.json.
        Each inner list is one week's questions (plain strings, no question IDs).
        Returns None if not set — callers fall back to the default QUESTION_ROTATION.
        """
        return self._data.get("chat_questions")

    @property
    def persona(self) -> str | None:
        """Optional persona tag from profile.json (e.g. 'skeptic', 'compliance')."""
        return self._data.get("persona")

    # ── Module-level globals activation ───────────────────────────────────────

    def activate(self) -> None:
        """
        Write this tenant's values into module-level globals so that legacy
        `from src.config import DISTRICT_DOMAIN` imports pick up the right value.
        Also configures base_generator with the correct domain/zone values.
        Must be called by runner.py before any generators or agents run.
        """
        import src.config as _cfg
        _cfg.DISTRICT_DOMAIN = self.domain
        _cfg.STUDENT_DOMAIN = self.student_domain
        _cfg.ZONE_STAFF = self.zone_staff
        _cfg.ZONE_STUDENT = self.zone_student
        _cfg.ZONE_DMZ = self.zone_dmz
        _cfg.ZONE_SERVER = self.zone_server
        _cfg.ZONE_IOT = self.zone_iot
        _cfg.ZONE_MGMT = self.zone_mgmt
        _cfg.STATE_FILE = self.state_file
        _cfg.CHANGELOG_DIR = self.changelog_dir
        _cfg.LOGS_DIR = self.logs_dir
        _cfg.PASSES_FILE = self.passes_file
        _cfg.IT_ADMIN_EMAIL = self.it_admin_email
        _cfg.IT_ADMIN_PASSWORD = self.it_admin_password
        _cfg.CTO_EMAIL = self.cto_email
        _cfg.CTO_PASSWORD = self.cto_password
        _cfg.TENANT_ID = self.tenant_id
        _cfg.TENANT_NAME = self.tenant_name

        # Reconfigure base_generator so domain/zone-dependent functions update
        from src.generators import base_generator
        base_generator.configure(self)


def list_tenants() -> list[str]:
    """Return slugs of all tenants that have a profile.json."""
    if not TENANTS_DIR.exists():
        return []
    return sorted(
        d.name
        for d in TENANTS_DIR.iterdir()
        if d.is_dir() and (d / "profile.json").exists()
    )


# ── Legacy module-level globals (set by TenantConfig.activate()) ──────────────
# These exist so that files using `from src.config import DISTRICT_DOMAIN` still
# work. They default to Lakewood values and are overwritten by activate().
DISTRICT_DOMAIN = "lusd.local"
STUDENT_DOMAIN = "lusd.edu"
ZONE_STAFF = "10.1"
ZONE_STUDENT = "10.2"
ZONE_DMZ = "10.3"
ZONE_SERVER = "10.4"
ZONE_IOT = "10.5"
ZONE_MGMT = "10.0"

STATE_FILE = TENANTS_DIR / "lakewood" / "district_state" / "current.json"
CHANGELOG_DIR = TENANTS_DIR / "lakewood" / "district_state" / "changelog"
LOGS_DIR = TENANTS_DIR / "lakewood" / "logs"
PASSES_FILE = TENANTS_DIR / "lakewood" / "logs" / "consecutive_passes.json"

IT_ADMIN_EMAIL = os.environ.get("AI_TENANT_LAKEWOOD_IT_ADMIN_EMAIL",
                                os.environ.get("AI_TENANT_IT_ADMIN_EMAIL", "jsmith@lusd.local"))
IT_ADMIN_PASSWORD = os.environ.get("AI_TENANT_LAKEWOOD_IT_ADMIN_PASSWORD",
                                   os.environ.get("AI_TENANT_IT_ADMIN_PASSWORD", ""))
CTO_EMAIL = os.environ.get("AI_TENANT_LAKEWOOD_CTO_EMAIL",
                           os.environ.get("AI_TENANT_CTO_EMAIL", "msantos@lusd.local"))
CTO_PASSWORD = os.environ.get("AI_TENANT_LAKEWOOD_CTO_PASSWORD",
                              os.environ.get("AI_TENANT_CTO_PASSWORD", ""))
TENANT_ID = "tenant-ai-lakewood"
TENANT_NAME = "Lakewood Unified School District"
