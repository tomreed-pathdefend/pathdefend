import uuid
import logging
import boto3
from fastapi import APIRouter, Header, HTTPException, Depends
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.tenant import Tenant
from app.models.member import TenantMember, MemberRole, MemberStatus
from app.core.config import settings
from app.core.auth import require_viewer

logger = logging.getLogger(__name__)
router = APIRouter()


class ProvisionRequest(BaseModel):
    sub: str
    email: str
    company_name: str
    username: str
    user_pool_id: str


@router.post("/provision")
def provision_tenant(
    body: ProvisionRequest,
    x_provision_secret: str = Header(...),
    db: Session = Depends(get_db),
):
    if x_provision_secret != settings.provision_secret:
        raise HTTPException(status_code=403, detail="Forbidden")

    # ── Invited user path ─────────────────────────────────────────────────────
    # If a tenant_members row exists for this email (status=invited), this is
    # an invitee confirming their account — activate them, don't create a tenant.
    invited = db.query(TenantMember).filter(
        TenantMember.email == body.email,
        TenantMember.status == MemberStatus.invited,
    ).first()

    if invited:
        invited.user_sub = body.sub
        invited.status = MemberStatus.active
        db.commit()
        return {"tenant_id": invited.tenant_id}

    # ── New tenant path ───────────────────────────────────────────────────────
    # Idempotent — skip if tenant already exists for this user
    existing = db.query(Tenant).filter(Tenant.owner_sub == body.sub).first()
    if existing:
        return {"tenant_id": existing.id}

    # Generate a unique slug from company name
    base_slug = body.company_name.lower().replace(" ", "-")[:50]
    slug = base_slug
    if db.query(Tenant).filter(Tenant.slug == slug).first():
        slug = f"{base_slug}-{uuid.uuid4().hex[:6]}"

    tenant = Tenant(
        id=str(uuid.uuid4()),
        name=body.company_name,
        slug=slug,
        owner_sub=body.sub,
    )
    db.add(tenant)
    db.flush()  # get tenant.id before committing

    # Create the owner TenantMember row
    owner = TenantMember(
        id=str(uuid.uuid4()),
        tenant_id=tenant.id,
        user_sub=body.sub,
        email=body.email,
        role=MemberRole.owner,
        status=MemberStatus.active,
    )
    db.add(owner)
    db.commit()
    return {"tenant_id": tenant.id}


@router.get("/me")
def get_me(
    member=Depends(require_viewer()),
    db: Session = Depends(get_db),
):
    """Return the current user's email, role, and their tenant's display name."""
    tenant = db.query(Tenant).filter(Tenant.id == member.tenant_id).first()
    return {
        "email": member.email,
        "role": member.role,
        "tenant_name": tenant.name if tenant else "",
    }


class DemoRequest(BaseModel):
    name: str
    email: EmailStr
    district: str
    district_size: str
    message: str = ""


@router.post("/demo-request", status_code=200)
def request_demo(body: DemoRequest):
    """Public endpoint — capture a pilot/demo request and notify via SES."""
    subject = f"PathDefend Demo Request — {body.district}"
    body_text = (
        f"New demo request from pathdefend.com\n\n"
        f"Name:          {body.name}\n"
        f"Email:         {body.email}\n"
        f"District:      {body.district}\n"
        f"District size: {body.district_size}\n"
        f"Message:       {body.message or '(none)'}\n"
    )
    try:
        ses = boto3.client("ses", region_name="us-west-2")
        ses.send_email(
            Source="noreply@pathdefend.com",
            Destination={"ToAddresses": ["demo@pathdefend.com"]},
            ReplyToAddresses=[body.email],
            Message={
                "Subject": {"Data": subject},
                "Body": {"Text": {"Data": body_text}},
            },
        )
    except Exception as e:
        logger.error("SES send failed for demo request from %s: %s", body.email, e)
    return {"ok": True}
