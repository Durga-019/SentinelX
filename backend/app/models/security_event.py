import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, JSON, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.alert import Alert
    from app.models.incident_event import IncidentEvent
    from app.models.log_source import LogSource


class Severity(str, enum.Enum):
    """Normalized security severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SecurityEvent(Base):
    """Normalized security telemetry event ingested from a log source."""

    __tablename__ = "security_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    source_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("log_sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    severity: Mapped[Severity] = mapped_column(
        Enum(
            Severity,
            name="severity_level",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        default=Severity.INFO,
        nullable=False,
        index=True,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    source_ip: Mapped[Optional[str]] = mapped_column(
        String(45), nullable=True, index=True
    )
    dest_ip: Mapped[Optional[str]] = mapped_column(
        String(45), nullable=True, index=True
    )
    user_name: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    raw_data: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    normalized_data: Mapped[Dict[str, Any]] = mapped_column(
        JSON, default=dict, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )

    source: Mapped[Optional["LogSource"]] = relationship(
        "LogSource", back_populates="events"
    )
    alerts: Mapped[List["Alert"]] = relationship(
        "Alert", back_populates="event", cascade="all, delete-orphan"
    )
    incident_links: Mapped[List["IncidentEvent"]] = relationship(
        "IncidentEvent", back_populates="event", cascade="all, delete-orphan"
    )
