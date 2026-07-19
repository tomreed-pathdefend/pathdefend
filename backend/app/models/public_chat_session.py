import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, JSON, Integer
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class PublicChatSession(Base):
    __tablename__ = "public_chat_sessions"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    page: Mapped[str] = mapped_column(String(64), nullable=True)  # homepage, login, register, etc.
    messages: Mapped[list] = mapped_column(JSON, default=list)    # [{role, content, ts}]
    message_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_message_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
