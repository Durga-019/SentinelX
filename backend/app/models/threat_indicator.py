import enum
import uuid
from datetime import datetime, timezone
from typing import List

from sqlalchemy import DateTime, Enum, Integer, JSON, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class IndicatorType(str, enum.Enum):
    """Supported Threat Intelligence Indicator of Compromise (IoC) types."""

    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    EMAIL = "email"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ThreatIndicator(Base):
    """Threat intelligence indicator record (IP, domain, file hash, email)."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "value", name="uq_indicator_type_value"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    indicator_type: Mapped[IndicatorType] = mapped_column(
        Enum(
            IndicatorType,
            name="indicator_type",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        nullable=False,
        index=True,
    )
    value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    reputation_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    source: Mapped[str] = mapped_column(String(255), nullable=False)
    tags: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
