"""
Cognito Post Confirmation Lambda trigger.
Called after a user confirms their email.

Two paths:
  1. New registrant  → creates a new Tenant + owner TenantMember
  2. Invited user    → activates existing invited TenantMember (no new Tenant)

The backend /api/v1/auth/provision handles both cases — it checks for a
pending invite row first, and falls back to new-tenant creation if not found.
"""

import json
import os
import urllib.request
import urllib.error


def handler(event, context):
    # Only handle email confirmation (not admin-initiated creation)
    if event.get("triggerSource") not in (
        "PostConfirmation_ConfirmSignUp",
        "PostConfirmation_ConfirmForgotPassword",
    ):
        return event

    # Skip password resets — only provision on sign-up confirmation
    if event.get("triggerSource") == "PostConfirmation_ConfirmForgotPassword":
        return event

    attrs = event["request"]["userAttributes"]
    email = attrs.get("email", "")
    sub = attrs.get("sub", "")
    username = event["userName"]
    user_pool_id = event["userPoolId"]

    # Use custom:company_name if provided, otherwise derive from email domain.
    # Invited users won't have company_name — the backend will ignore it.
    company_name = attrs.get("custom:company_name", "").strip()
    if not company_name:
        domain = email.split("@")[-1]
        company_name = domain.split(".")[0].replace("-", " ").title()

    backend_url = os.environ["BACKEND_URL"]
    provision_secret = os.environ["PROVISION_SECRET"]

    payload = json.dumps({
        "sub": sub,
        "email": email,
        "company_name": company_name,
        "username": username,
        "user_pool_id": user_pool_id,
    }).encode()

    req = urllib.request.Request(
        f"{backend_url}/api/v1/auth/provision",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Provision-Secret": provision_secret,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            print(f"Provisioned: {resp.read().decode()}")
    except urllib.error.HTTPError as e:
        print(f"Provision HTTP error {e.code}: {e.read().decode()}")
    except Exception as e:
        print(f"Provision failed: {e}")

    return event
