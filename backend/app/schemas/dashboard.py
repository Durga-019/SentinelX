import uuid
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel

from app.models.alert import AlertStatus
from app.models.security_event import Severity


class DashboardStats(BaseModel):
    """Top-level SOC KPI metrics."""

    total_events: int
    total_alerts: int
    open_alerts: int
    critical_alerts: int
    active_incidents: int
    resolved_incidents: int
    threat_indicators: int
    average_risk_score: float
    events_last_24h: int
    alerts_last_24h: int


class AlertTrend(BaseModel):
    """Time-bucketed alert count trend item."""

    date: str
    total: int
    critical: int
    high: int
    medium: int
    low: int


class SeverityDistribution(BaseModel):
    """Count and percentage breakdown by severity level."""

    severity: Severity
    count: int
    percentage: float


class RecentAlertItem(BaseModel):
    """Summary alert item for dashboard recent alerts widget."""

    id: uuid.UUID
    rule_name: str
    severity: Severity
    risk_score: int
    status: AlertStatus
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    source_ip: Optional[str] = None
    user_name: Optional[str] = None
    created_at: datetime


class TopSourceItem(BaseModel):
    """Top event source IP or log source summary."""

    source: str
    source_type: str
    event_count: int
    alert_count: int
    max_risk_score: int


class DashboardOverviewResponse(BaseModel):
    """Optional combined dashboard wrapper."""

    stats: DashboardStats
    trends: List[AlertTrend]
    severity_distribution: List[SeverityDistribution]
