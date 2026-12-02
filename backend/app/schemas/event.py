import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.security_event import Severity
from app.schemas.alert import AlertResponse


class SecurityEventCreate(BaseModel):
    """Schema representing a single normalized or semi-structured security event."""

    source_id: Optional[uuid.UUID] = None
    event_type: str = Field(..., min_length=1, max_length=100)
    severity: Severity = Severity.INFO
    timestamp: Optional[datetime] = None
    source_ip: Optional[str] = Field(default=None, max_length=45)
    dest_ip: Optional[str] = Field(default=None, max_length=45)
    user_name: Optional[str] = Field(default=None, max_length=255)
    raw_data: Dict[str, Any] = Field(default_factory=dict)
    normalized_data: Dict[str, Any] = Field(default_factory=dict)


class SecurityEventResponse(BaseModel):
    """Serialized security event returned from the API."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_id: Optional[uuid.UUID] = None
    event_type: str
    severity: Severity
    timestamp: datetime
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    user_name: Optional[str] = None
    raw_data: Dict[str, Any]
    normalized_data: Dict[str, Any]
    created_at: datetime


class LogUpload(BaseModel):
    """Batch log ingestion payload supporting structured JSON, syslog, CSV, or Windows events."""

    source_id: Optional[uuid.UUID] = None
    source_name: Optional[str] = None
    source_type: str = Field(default="json", max_length=100)
    events: List[Union[Dict[str, Any], str, SecurityEventCreate]] = Field(
        ..., min_length=1
    )

    @model_validator(mode="before")
    @classmethod
    def accept_logs_alias(cls, data: Any) -> Any:
        if isinstance(data, dict) and "events" not in data and "logs" in data:
            updated = dict(data)
            updated["events"] = updated.pop("logs")
            return updated
        return data


class LogUploadResponse(BaseModel):
    """Summary returned after ingesting and analyzing uploaded security logs."""

    ingested_count: int
    alerts_generated: int
    anomalies_detected: int
    events: List[SecurityEventResponse]
    alerts: List[AlertResponse]


class PaginatedEventsResponse(BaseModel):
    """Paginated list of security events."""

    items: List[SecurityEventResponse]
    total: int
    page: int
    page_size: int
    pages: int
