import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Boolean, Float
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class TenantAlert(Base):
    __tablename__ = "tenant_alerts"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(String, nullable=True)
    asset_raw_id: Mapped[str] = mapped_column(String(512), nullable=False)
    asset_ip: Mapped[str] = mapped_column(String(64), nullable=True)
    asset_name: Mapped[str] = mapped_column(String(512), nullable=True)
    mitre_technique: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=True)
    category: Mapped[str] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=True, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=True)
    source_alert_id: Mapped[str] = mapped_column(String(256), nullable=True, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
