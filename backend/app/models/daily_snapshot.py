import uuid
from datetime import date, datetime
from sqlalchemy import String, Integer, Float, Date, DateTime, JSON, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class DailySnapshot(Base):
    __tablename__ = "daily_snapshots"
    __table_args__ = (
        UniqueConstraint("tenant_id", "snapshot_date", name="uq_daily_snapshot_tenant_date"),
    )

    id: Mapped[str] = mapped_column(
        String, primary_key=True, default=lambda: str(uuid.uuid4())
    )
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)

    scan_ids: Mapped[list] = mapped_column(JSON, default=list)
    scan_count: Mapped[int] = mapped_column(Integer, default=0)

    assets_total: Mapped[int] = mapped_column(Integer, default=0)
    identities_total: Mapped[int] = mapped_column(Integer, default=0)
    vulnerabilities_total: Mapped[int] = mapped_column(Integer, default=0)
    alerts_total: Mapped[int] = mapped_column(Integer, default=0)
    connections_total: Mapped[int] = mapped_column(Integer, default=0)
    edges_total: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    parse_errors: Mapped[int] = mapped_column(Integer, default=0)

    attack_paths: Mapped[list] = mapped_column(JSON, default=list)
    attack_path_count: Mapped[int] = mapped_column(Integer, default=0)

    new_paths: Mapped[list] = mapped_column(JSON, default=list)
    resolved_paths: Mapped[list] = mapped_column(JSON, default=list)
    new_assets: Mapped[list] = mapped_column(JSON, default=list)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
