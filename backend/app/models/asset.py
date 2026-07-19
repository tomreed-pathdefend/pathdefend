import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Boolean, JSON, Float
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class TenantAsset(Base):
    __tablename__ = "tenant_assets"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(String, nullable=True)
    raw_id: Mapped[str] = mapped_column(String(512), nullable=False)
    display_name: Mapped[str] = mapped_column(String(512), nullable=True)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=True)
    platform: Mapped[str] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=True, index=True)
    fqdn: Mapped[str] = mapped_column(String(512), nullable=True)
    os_version: Mapped[str] = mapped_column(String(255), nullable=True)
    is_internet_facing: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    criticality: Mapped[str] = mapped_column(String(32), nullable=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=True)
    technology_stack: Mapped[list] = mapped_column(JSON, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
