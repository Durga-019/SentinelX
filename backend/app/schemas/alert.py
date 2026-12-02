import uuid
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.alert import AlertStatus
from app.models.security_event import Severity


class AlertResponse(BaseModel):
    """Serialized security alert returned from the API."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_id: uuid.UUID
    rule_name: str
    severity: Severity
    risk_score: int = Field(..., ge=0, le=100)
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    status: AlertStatus
    assigned_to: Optional[uuid.UUID] = None
    ai_explanation: Optional[str] = None
    created_at: datetime


class AlertUpdate(BaseModel):
    """Schema for updating an alert's triage status or assignee."""

    status: Optional[AlertStatus] = None
    assigned_to: Optional[uuid.UUID] = None
    ai_explanation: Optional[str] = None


class AlertExplainResponse(BaseModel):
    """Structured AI-generated alert explanation response."""

    alert_id: uuid.UUID
    rule_name: str
    explanation: str
    generated_at: datetime


class PaginatedAlertsResponse(BaseModel):
    """Paginated list of alerts."""

    items: List[AlertResponse]
    total: int
    page: int
    page_size: int
    pages: int
