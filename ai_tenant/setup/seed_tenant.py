"""
One-time setup script — creates an AI tenant in Cognito + PathDefend backend.

Usage:
  python setup/seed_tenant.py --tenant lakewood
  python setup/seed_tenant.py --tenant westridge

What it does:
  1. Creates the IT Admin Cognito user for this tenant
  2. Creates the CTO Cognito user for this tenant
  3. Calls POST /auth/provision for IT Admin → creates tenant + owner TenantMember
  4. Adds CTO as viewer member

Prerequisites:
  - AWS credentials configured (for Cognito admin operations)
  - Backend running and reachable at AI_TENANT_BACKEND_URL
  - AI_TENANT_PROVISION_SECRET set in .env
  - AI_TENANT_{SLUG}_IT_ADMIN_PASSWORD set in .env
  - AI_TENANT_{SLUG}_CTO_PASSWORD set in .env (optional)
  - tenants/{slug}/profile.json exists with it_admin_email + cto_email

Environment variables (shared, not per-tenant):
  AI_TENANT_COGNITO_USER_POOL_ID
  AI_TENANT_COGNITO_CLIENT_ID
  AI_TENANT_COGNITO_REGION
  AI_TENANT_PROVISION_SECRET
  AI_TENANT_BACKEND_URL

Per-tenant credentials:
  AI_TENANT_{SLUG}_IT_ADMIN_PASSWORD
  AI_TENANT_{SLUG}_CTO_PASSWORD  (optional)
"""
import argparse
import sys
import os
import httpx
import boto3

# Allow running from project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config import (
    TenantConfig,
    COGNITO_REGION, COGNITO_USER_POOL_ID, COGNITO_CLIENT_ID,
    BACKEND_URL, PROVISION_SECRET,
)


def main():
    parser = argparse.ArgumentParser(description="Seed an AI tenant in Cognito + PathDefend")
    parser.add_argument("--tenant", default="lakewood",
                        help="Tenant slug (must match a profile in tenants/{slug}/profile.json)")
    args = parser.parse_args()

    config = TenantConfig(args.tenant)
    config.activate()

    if not COGNITO_USER_POOL_ID:
        print("ERROR: AI_TENANT_COGNITO_USER_POOL_ID not set")
        sys.exit(1)
    if not config.it_admin_password:
        print(f"ERROR: AI_TENANT_{args.tenant.upper()}_IT_ADMIN_PASSWORD not set")
        sys.exit(1)
    if not PROVISION_SECRET:
        print("ERROR: AI_TENANT_PROVISION_SECRET not set")
        sys.exit(1)

    cognito = boto3.client("cognito-idp", region_name=COGNITO_REGION)

    # ── Step 1: Create IT Admin user ─────────────────────────────────────────
    print(f"Creating Cognito user: {config.it_admin_email}")
    admin_sub = _create_cognito_user(
        cognito, config.it_admin_email, config.it_admin_password,
        display_name=config.permanent_users[0]["display"] if config.permanent_users else "IT Admin",
        company=config.tenant_name,
    )
    print(f"  → sub: {admin_sub}")

    # ── Step 2: Create CTO user ───────────────────────────────────────────────
    print(f"Creating Cognito user: {config.cto_email}")
    cto_display = next(
        (u["display"] for u in config.permanent_users if u["sam"] in config.cto_email.split("@")[0]),
        "CTO",
    )
    cto_sub = _create_cognito_user(
        cognito, config.cto_email, config.cto_password or "ChangeMeSecure123!",
        display_name=cto_display,
        company=config.tenant_name,
    )
    print(f"  → sub: {cto_sub}")

    # ── Step 3: Provision tenant for IT Admin ─────────────────────────────────
    print(f"Provisioning tenant for {config.it_admin_email}")
    tenant_id = _provision(
        sub=admin_sub,
        email=config.it_admin_email,
        company_name=config.tenant_name,
        username=config.it_admin_email.split("@")[0],
        user_pool_id=COGNITO_USER_POOL_ID,
    )
    print(f"  → tenant_id: {tenant_id}")

    # Verify it matches the expected tenant_id
    if tenant_id != config.tenant_id:
        print(f"  ⚠ Warning: provisioned tenant_id '{tenant_id}' differs from "
              f"profile.json tenant_id '{config.tenant_id}'")
        print(f"  Update profile.json if this is a new tenant.")

    # ── Step 4: Add CTO as viewer ─────────────────────────────────────────────
    print(f"Adding {config.cto_email} as viewer")
    _provision(
        sub=cto_sub,
        email=config.cto_email,
        company_name=config.tenant_name,
        username=config.cto_email.split("@")[0],
        user_pool_id=COGNITO_USER_POOL_ID,
    )
    print("  → added (joins existing tenant as active member)")

    print("\n" + "=" * 60)
    print(f"Setup complete for tenant: {args.tenant}")
    print("=" * 60)
    print(f"Add to your .env file if not already present:")
    env_prefix = f"AI_TENANT_{args.tenant.upper()}_"
    print(f"{env_prefix}IT_ADMIN_EMAIL={config.it_admin_email}")
    print(f"{env_prefix}IT_ADMIN_PASSWORD=<your-password>")
    print(f"{env_prefix}CTO_EMAIL={config.cto_email}")
    print(f"{env_prefix}CTO_PASSWORD=<your-password>")
    print("=" * 60)


def _create_cognito_user(cognito, email: str, password: str, display_name: str, company: str) -> str:
    """Create Cognito user, return sub. Idempotent — skips if already exists."""
    try:
        resp = cognito.admin_create_user(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=email,
            UserAttributes=[
                {"Name": "email", "Value": email},
                {"Name": "email_verified", "Value": "true"},
                {"Name": "name", "Value": display_name},
                {"Name": "custom:company_name", "Value": company},
            ],
            TemporaryPassword=password,
            MessageAction="SUPPRESS",
        )
        sub = next(
            a["Value"] for a in resp["User"]["Attributes"] if a["Name"] == "sub"
        )
        cognito.admin_set_user_password(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=email,
            Password=password,
            Permanent=True,
        )
        return sub

    except cognito.exceptions.UsernameExistsException:
        print(f"  (user already exists, fetching sub)")
        resp = cognito.admin_get_user(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=email,
        )
        return next(
            a["Value"] for a in resp["UserAttributes"] if a["Name"] == "sub"
        )


def _provision(sub: str, email: str, company_name: str, username: str, user_pool_id: str) -> str:
    """Call POST /auth/provision. Returns tenant_id."""
    resp = httpx.post(
        f"{BACKEND_URL}/api/v1/auth/provision",
        json={
            "sub": sub,
            "email": email,
            "company_name": company_name,
            "username": username,
            "user_pool_id": user_pool_id,
        },
        headers={"x-provision-secret": PROVISION_SECRET},
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()["tenant_id"]


if __name__ == "__main__":
    main()
