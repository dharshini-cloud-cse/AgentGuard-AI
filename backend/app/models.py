from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from datetime import datetime, timezone

from app.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)

    event_type = Column(String(50), nullable=False)

    risk_score = Column(Integer, default=0)

    risk_level = Column(String(20), default="LOW")

    action = Column(String(20), default="ALLOW")

    is_suspicious = Column(Boolean, default=False)

    sensitive_data_found = Column(Boolean, default=False)

    findings = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )