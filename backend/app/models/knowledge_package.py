from datetime import datetime
from sqlalchemy import String, DateTime, Integer, Float, JSON
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class KnowledgePackageRecord(Base):
    __tablename__ = "knowledge_packages"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    local_stack_version: Mapped[str] = mapped_column(String(20), default="1.0.0")

    # Ontology stats
    node_count: Mapped[int] = mapped_column(Integer, default=0)
    edge_count: Mapped[int] = mapped_column(Integer, default=0)
    internet_facing_count: Mapped[int] = mapped_column(Integer, default=0)
    node_type_distribution: Mapped[dict] = mapped_column(JSON, default=dict)
    edge_type_distribution: Mapped[dict] = mapped_column(JSON, default=dict)

    # Intelligence (anonymized)
    attack_patterns: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    cves: Mapped[list] = mapped_column(JSON, default=list)
    technology_stack: Mapped[list] = mapped_column(JSON, default=list)
    risk_features: Mapped[dict] = mapped_column(JSON, default=dict)
    derived_context: Mapped[dict] = mapped_column(JSON, default=dict)
