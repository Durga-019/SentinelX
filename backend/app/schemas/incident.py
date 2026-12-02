import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.incident import IncidentStatus
from app.models.response_action import ResponseActionStatus
from app.models.security_event import Severity


class IncidentCreate(BaseModel):
    """Schema for creating a new security incident."""

    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    severity: Severity = Severity.MEDIUM
    status: IncidentStatus = IncidentStatus.OPEN
    assigned_to: Optional[uuid.UUID] = None
    event_ids: List[uuid.UUID] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    """Schema for updating incident fields."""

    title: Optional[str] = Field(default=None, min_length=1, max_length=255)
    description: Optional[str] = None
    severity: Optional[Severity] = None
    status: Optional[IncidentStatus] = None
    assigned_to: Optional[uuid.UUID] = None


class IncidentEventLink(BaseModel):
    """Schema for linking security events to an incident."""

    event_ids: List[uuid.UUID] = Field(..., min_length=1)


class ResponseActionCreate(BaseModel):
    """Schema for proposing a SOAR response action on an incident."""

    action_type: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Supported: block_ip, disable_account, isolate_host, kill_process",
    )
    target: str = Field(..., min_length=1, max_length=255)
    parameters: Dict[str, Any] = Field(default_factory=dict)


class ResponseActionResponse(BaseModel):
    """Serialized response action record."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    action_type: str
    target: str
    parameters: Dict[str, Any]
    status: ResponseActionStatus
    approved_by: Optional[uuid.UUID] = None
    executed_at: Optional[datetime] = None
    result: Optional[Dict[str, Any]] = None
    created_at: datetime


class IncidentResponse(BaseModel):
    """Serialized security incident returned from the API."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: Optional[str] = None
    severity: Severity
    status: IncidentStatus
    assigned_to: Optional[uuid.UUID] = None
    created_at: datetime
    updated_at: datetime
    event_ids: List[uuid.UUID] = Field(default_factory=list)
    response_actions: List[ResponseActionResponse] = Field(default_factory=list)


class PaginatedIncidentsResponse(BaseModel):
    """Paginated list of security incidents."""

    items: List[IncidentResponse]
    total: int
    page: int
    page_size: int
    pages: int
