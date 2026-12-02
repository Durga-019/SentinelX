import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List

from sqlalchemy import DateTime, Enum, JSON, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.security_event import SecurityEvent


class LogSourceStatus(str, enum.Enum):
    """Operational status of a configured log ingestion source."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    ERROR = "error"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class LogSource(Base):
    """Telemetry/log ingestion source definition."""

    __tablename__ = "log_sources"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[LogSourceStatus] = mapped_column(
        Enum(
            LogSourceStatus,
            name="log_source_status",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        default=LogSourceStatus.ACTIVE,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )

    events: Mapped[List["SecurityEvent"]] = relationship(
        "SecurityEvent", back_populates="source"
    )
