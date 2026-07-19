import uuid
import boto3
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime
from app.core.database import get_db
from app.core.auth import require_analyst, require_admin, require_owner, get_current_member
from app.core.config import settings
from app.models.member import TenantMember, MemberRole, MemberStatus

router = APIRouter()

# Roles that can be assigned via invite or role change (owner is never directly assigned)
_ASSIGNABLE_ROLES = {MemberRole.admin, MemberRole.analyst, MemberRole.viewer}


class MemberResponse(BaseModel):
    id: str
    email: str
    role: str
    status: str
    invited_by: Optional[str] = None
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class InviteRequest(BaseModel):
    email: EmailStr
    role: MemberRole


class ChangeRoleRequest(BaseModel):
    role: MemberRole


@router.get("/", response_model=list[MemberResponse])
def list_members(
    member=Depends(require_admin()),
    db: Session = Depends(get_db),
):
    return db.query(TenantMember).filter(
        TenantMember.tenant_id == member.tenant_id,
    ).all()


@router.post("/invite", response_model=MemberResponse, status_code=status.HTTP_201_CREATED)
def invite_member(
    body: InviteRequest,
    member=Depends(require_admin()),
    db: Session = Depends(get_db),
):
    if body.role not in _ASSIGNABLE_ROLES:
        raise HTTPException(status_code=400, detail="Cannot assign the 'owner' role via invite")

    # Check for duplicate email in this tenant
    existing = db.query(TenantMember).filter(
        TenantMember.tenant_id == member.tenant_id,
        TenantMember.email == body.email,
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="This email is already a member or has a pending invite")

    new_member = TenantMember(
        id=str(uuid.uuid4()),
        tenant_id=member.tenant_id,
        email=body.email,
        role=body.role,
        invited_by=member.user_sub,
        status=MemberStatus.invited,
    )
    db.add(new_member)
    db.commit()
    db.refresh(new_member)

    # Send Cognito invite email (AdminCreateUser with temp password)
    try:
        cognito = boto3.client("cognito-idp", region_name=settings.cognito_region)
        cognito.admin_create_user(
            UserPoolId=settings.cognito_user_pool_id,
            Username=body.email,
            UserAttributes=[{"Name": "email", "Value": body.email}],
            DesiredDeliveryMediums=["EMAIL"],
        )
    except cognito.exceptions.UsernameExistsException:
        # User already has a Cognito account — the Post Confirmation Lambda will
        # link them when they next sign in with the invited tenant.
        pass
    except Exception as e:
        # Don't fail the invite if Cognito delivery fails — member row is created.
        print(f"Cognito invite warning: {e}")

    return new_member


@router.patch("/{member_id}/role", response_model=MemberResponse)
def change_member_role(
    member_id: str,
    body: ChangeRoleRequest,
    current=Depends(require_owner()),
    db: Session = Depends(get_db),
):
    target = db.query(TenantMember).filter(
        TenantMember.id == member_id,
        TenantMember.tenant_id == current.tenant_id,
    ).first()
    if not target:
        raise HTTPException(status_code=404, detail="Member not found")
    if target.id == current.id:
        raise HTTPException(status_code=400, detail="Cannot change your own role")

    # Ownership transfer: new owner gets owner, current becomes admin
    if body.role == MemberRole.owner:
        current.role = MemberRole.admin
        db.add(current)

    target.role = body.role
    db.commit()
    db.refresh(target)
    return target


@router.delete("/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    member_id: str,
    current=Depends(require_owner()),
    db: Session = Depends(get_db),
):
    target = db.query(TenantMember).filter(
        TenantMember.id == member_id,
        TenantMember.tenant_id == current.tenant_id,
    ).first()
    if not target:
        raise HTTPException(status_code=404, detail="Member not found")
    if target.id == current.id:
        raise HTTPException(status_code=400, detail="Cannot remove yourself")
    if target.role == MemberRole.owner:
        raise HTTPException(status_code=400, detail="Cannot remove the owner — transfer ownership first")

    db.delete(target)
    db.commit()
