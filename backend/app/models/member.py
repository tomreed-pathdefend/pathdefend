import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Enum, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base
import enum


class MemberRole(str, enum.Enum):
    owner = "owner"
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


class MemberStatus(str, enum.Enum):
    active = "active"
    invited = "invited"
    suspended = "suspended"


class TenantMember(Base):
    __tablename__ = "tenant_members"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_sub", name="uq_tenant_user_sub"),
        UniqueConstraint("tenant_id", "email", name="uq_tenant_email"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    user_sub: Mapped[str] = mapped_column(String(255), nullable=True)  # null until invite is accepted
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[MemberRole] = mapped_column(Enum(MemberRole), nullable=False)
    invited_by: Mapped[str] = mapped_column(String(255), nullable=True)  # sub of inviter
    status: Mapped[MemberStatus] = mapped_column(Enum(MemberStatus), default=MemberStatus.active)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
