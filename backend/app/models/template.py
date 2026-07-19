import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, JSON, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class IndustryTemplate(Base):
    __tablename__ = "industry_templates"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    industry: Mapped[str] = mapped_column(String(100), nullable=False)  # healthcare, finance, etc.
    description: Mapped[str] = mapped_column(String(1000), nullable=False)
    graph_definition: Mapped[dict] = mapped_column(JSON, nullable=False)  # nodes + edges for Neo4j
    attack_paths: Mapped[dict] = mapped_column(JSON, default=list)
    compliance_frameworks: Mapped[dict] = mapped_column(JSON, default=list)  # HIPAA, PCI-DSS, etc.
    is_public: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
