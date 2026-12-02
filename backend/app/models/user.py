import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, List

from sqlalchemy import DateTime, Enum, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.alert import Alert
    from app.models.incident import Incident
    from app.models.response_action import ResponseAction


class UserRole(str, enum.Enum):
    """Supported RBAC roles for SentinelX users."""

    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """Platform user account."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    email: Mapped[str] = mapped_column(
        String(255), unique=True, index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        Enum(
            UserRole,
            name="user_role",
            values_callable=lambda obj: [e.value for e in obj],
        ),
        default=UserRole.ANALYST,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )

    assigned_alerts: Mapped[List["Alert"]] = relationship(
        "Alert", back_populates="assignee", foreign_keys="Alert.assigned_to"
    )
    assigned_incidents: Mapped[List["Incident"]] = relationship(
        "Incident", back_populates="assignee", foreign_keys="Incident.assigned_to"
    )
    approved_actions: Mapped[List["ResponseAction"]] = relationship(
        "ResponseAction",
        back_populates="approver",
        foreign_keys="ResponseAction.approved_by",
    )
