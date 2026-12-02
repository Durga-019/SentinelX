import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.security_event import Severity

if TYPE_CHECKING:
    from app.models.security_event import SecurityEvent
    from app.models.user import User


class AlertStatus(str, enum.Enum):
    """Triage lifecycle statuses for security alerts."""

    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Alert(Base):
    """Detection alert generated from security events."""

    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    severity: Mapped[Severity] = mapped_column(
        Enum(
            Severity,
            name="severity_level",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        default=Severity.MEDIUM,
        nullable=False,
        index=True,
    )
    risk_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    status: Mapped[AlertStatus] = mapped_column(
        Enum(
            AlertStatus,
            name="alert_status",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        default=AlertStatus.NEW,
        nullable=False,
        index=True,
    )
    assigned_to: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    ai_explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )

    event: Mapped["SecurityEvent"] = relationship(
        "SecurityEvent", back_populates="alerts"
    )
    assignee: Mapped[Optional["User"]] = relationship(
        "User", back_populates="assigned_alerts", foreign_keys=[assigned_to]
    )
