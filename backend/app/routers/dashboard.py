from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.models.alert import Alert, AlertStatus
from app.models.incident import Incident, IncidentStatus
from app.models.security_event import SecurityEvent, Severity
from app.models.threat_indicator import ThreatIndicator
from app.models.user import User
from app.schemas.dashboard import (
    AlertTrend,
    DashboardStats,
    RecentAlertItem,
    SeverityDistribution,
    TopSourceItem,
)
from app.services.auth import get_current_user

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get(
    "/stats",
    response_model=DashboardStats,
    summary="Get high-level SOC metrics and counts",
)
async def get_dashboard_stats(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DashboardStats:
    """Compute platform-wide counts and 24-hour activity KPIs."""
    since_24h = datetime.now(timezone.utc) - timedelta(hours=24)

    total_events = (
        await db.execute(select(func.count()).select_from(SecurityEvent))
    ).scalar_one()
    total_alerts = (
        await db.execute(select(func.count()).select_from(Alert))
    ).scalar_one()
    open_alerts = (
        await db.execute(
            select(func.count())
            .select_from(Alert)
            .where(Alert.status.in_([AlertStatus.NEW, AlertStatus.INVESTIGATING]))
        )
    ).scalar_one()
    critical_alerts = (
        await db.execute(
            select(func.count())
            .select_from(Alert)
            .where(Alert.severity == Severity.CRITICAL)
        )
    ).scalar_one()
    active_incidents = (
        await db.execute(
            select(func.count())
            .select_from(Incident)
            .where(
                Incident.status.in_(
                    [
                        IncidentStatus.OPEN,
                        IncidentStatus.INVESTIGATING,
                        IncidentStatus.CONTAINED,
                    ]
                )
            )
        )
    ).scalar_one()
    resolved_incidents = (
        await db.execute(
            select(func.count())
            .select_from(Incident)
            .where(
                Incident.status.in_([IncidentStatus.RESOLVED, IncidentStatus.CLOSED])
            )
        )
    ).scalar_one()
    threat_indicators = (
        await db.execute(select(func.count()).select_from(ThreatIndicator))
    ).scalar_one()
    avg_risk = (
        await db.execute(select(func.avg(Alert.risk_score)))
    ).scalar_one()
    events_last_24h = (
        await db.execute(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.timestamp >= since_24h)
        )
    ).scalar_one()
    alerts_last_24h = (
        await db.execute(
            select(func.count())
            .select_from(Alert)
            .where(Alert.created_at >= since_24h)
        )
    ).scalar_one()

    return DashboardStats(
        total_events=total_events,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        critical_alerts=critical_alerts,
        active_incidents=active_incidents,
        resolved_incidents=resolved_incidents,
        threat_indicators=threat_indicators,
        average_risk_score=round(float(avg_risk or 0.0), 2),
        events_last_24h=events_last_24h,
        alerts_last_24h=alerts_last_24h,
    )


@router.get(
    "/alert-trends",
    response_model=List[AlertTrend],
    summary="Get daily alert volume trend broken down by severity",
)
async def get_alert_trends(
    days: int = Query(14, ge=1, le=90),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[AlertTrend]:
    """Return time-series daily alert counts over the requested window."""
    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)
    start_dt = datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc)

    rows = (
        await db.execute(
            select(Alert.created_at, Alert.severity).where(Alert.created_at >= start_dt)
        )
    ).all()

    buckets: Dict[str, Dict[str, int]] = {}
    for offset in range(days):
        day_str = (start_date + timedelta(days=offset)).isoformat()
        buckets[day_str] = {
            "total": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

    for created_at, severity in rows:
        created_utc = (
            created_at.replace(tzinfo=timezone.utc)
            if created_at.tzinfo is None
            else created_at.astimezone(timezone.utc)
        )
        day_str = created_utc.date().isoformat()
        if day_str not in buckets:
            continue
        buckets[day_str]["total"] += 1
        sev_key = severity.value
        if sev_key in buckets[day_str]:
            buckets[day_str][sev_key] += 1

    return [AlertTrend(date=day, **counts) for day, counts in sorted(buckets.items())]


@router.get(
    "/severity-distribution",
    response_model=List[SeverityDistribution],
    summary="Get alert distribution across severity levels",
)
async def get_severity_distribution(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[SeverityDistribution]:
    """Return count and percentage breakdown of alerts per severity level."""
    rows = (
        await db.execute(
            select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)
        )
    ).all()

    counts = {sev: 0 for sev in Severity}
    for sev, cnt in rows:
        counts[sev] = int(cnt)

    total = sum(counts.values())
    result: List[SeverityDistribution] = []
    for sev in (
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ):
        cnt = counts[sev]
        pct = round((cnt / total) * 100.0, 2) if total > 0 else 0.0
        result.append(
            SeverityDistribution(severity=sev, count=cnt, percentage=pct)
        )
    return result


@router.get(
    "/recent-alerts",
    response_model=List[RecentAlertItem],
    summary="Get most recent alerts with key event context",
)
async def get_recent_alerts(
    limit: int = Query(10, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[RecentAlertItem]:
    """Return latest alerts enriched with source IP and user identity."""
    alerts = (
        (
            await db.execute(
                select(Alert)
                .options(selectinload(Alert.event))
                .order_by(desc(Alert.created_at), desc(Alert.risk_score))
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return [
        RecentAlertItem(
            id=al.id,
            rule_name=al.rule_name,
            severity=al.severity,
            risk_score=al.risk_score,
            status=al.status,
            mitre_tactic=al.mitre_tactic,
            mitre_technique=al.mitre_technique,
            source_ip=al.event.source_ip if al.event else None,
            user_name=al.event.user_name if al.event else None,
            created_at=al.created_at,
        )
        for al in alerts
    ]


@router.get(
    "/top-sources",
    response_model=List[TopSourceItem],
    summary="Get top event and alert source IPs or telemetry hosts",
)
async def get_top_sources(
    limit: int = Query(10, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[TopSourceItem]:
    """Aggregate event counts, alert counts, and max risk scores by source."""
    events = (
        (
            await db.execute(
                select(SecurityEvent).options(
                    selectinload(SecurityEvent.alerts),
                    selectinload(SecurityEvent.source),
                )
            )
        )
        .scalars()
        .all()
    )

    agg: Dict[str, Dict[str, object]] = defaultdict(
        lambda: {
            "source_type": "ip",
            "event_count": 0,
            "alert_count": 0,
            "max_risk_score": 0,
        }
    )

    for ev in events:
        if ev.source_ip:
            key = ev.source_ip
            src_type = "ip"
        elif ev.source:
            key = ev.source.name
            src_type = ev.source.source_type
        else:
            key = "unknown"
            src_type = "unknown"

        bucket = agg[key]
        bucket["source_type"] = src_type
        bucket["event_count"] = int(bucket["event_count"]) + 1
        bucket["alert_count"] = int(bucket["alert_count"]) + len(ev.alerts)
        for al in ev.alerts:
            if al.risk_score > int(bucket["max_risk_score"]):
                bucket["max_risk_score"] = al.risk_score

    ranked = sorted(
        agg.items(),
        key=lambda item: (
            int(item[1]["alert_count"]),
            int(item[1]["max_risk_score"]),
            int(item[1]["event_count"]),
        ),
        reverse=True,
    )[:limit]

    return [
        TopSourceItem(
            source=src,
            source_type=str(data["source_type"]),
            event_count=int(data["event_count"]),
            alert_count=int(data["alert_count"]),
            max_risk_score=int(data["max_risk_score"]),
        )
        for src, data in ranked
    ]
