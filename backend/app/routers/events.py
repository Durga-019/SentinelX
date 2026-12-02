from datetime import datetime, timedelta, timezone
import math
from typing import Any, Dict, List, Optional, Union
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.alert import Alert, AlertStatus
from app.models.log_source import LogSource, LogSourceStatus
from app.models.security_event import SecurityEvent, Severity
from app.models.user import User, UserRole
from app.schemas.alert import AlertResponse
from app.schemas.event import (
    LogUpload,
    LogUploadResponse,
    PaginatedEventsResponse,
    SecurityEventCreate,
    SecurityEventResponse,
)
from app.services.anomaly_detector import anomaly_detector
from app.services.auth import get_current_user, require_roles
from app.services.log_parser import log_parser
from app.services.mitre_mapping import get_mitre_mapping
from app.services.risk_scorer import risk_scorer
from app.services.threat_detector import threat_detector

router = APIRouter(prefix="/events", tags=["Security Events"])


async def _resolve_log_source(
    db: AsyncSession,
    source_id: Optional[uuid.UUID],
    source_name: Optional[str],
    source_type: str,
) -> LogSource:
    """Resolve an explicit LogSource or retrieve/create a default source for the format."""
    if source_id is not None:
        result = await db.execute(select(LogSource).where(LogSource.id == source_id))
        source = result.scalar_one_or_none()
        if source is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"LogSource '{source_id}' not found.",
            )
        return source

    target_name = source_name or f"default-{source_type.lower()}-ingestion"
    result = await db.execute(select(LogSource).where(LogSource.name == target_name))
    source = result.scalar_one_or_none()
    if source is not None:
        return source

    source = LogSource(
        name=target_name,
        source_type=source_type.lower(),
        config={"auto_created": True},
        status=LogSourceStatus.ACTIVE,
    )
    db.add(source)
    await db.flush()
    return source


@router.post(
    "/upload",
    response_model=LogUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest and analyze a batch of security logs",
)
async def upload_events(
    payload: Union[LogUpload, List[Union[Dict[str, Any], str, SecurityEventCreate]]],
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> LogUploadResponse:
    """Parse, normalize, persist, and run rule + ML threat detection on uploaded logs."""
    if isinstance(payload, list):
        if not payload:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Log array cannot be empty.",
            )
        raw_entries = payload
        source_id = None
        source_name = None
        source_type = "json"
    else:
        raw_entries = payload.events
        source_id = payload.source_id
        source_name = payload.source_name
        source_type = payload.source_type

    default_source = await _resolve_log_source(
        db=db,
        source_id=source_id,
        source_name=source_name,
        source_type=source_type,
    )

    try:
        parsed_entries = log_parser.parse_batch(raw_entries, source_type=source_type)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    created_events: List[SecurityEvent] = []
    for item in parsed_entries:
        raw_sid = item.get("source_id")
        if isinstance(raw_sid, str):
            try:
                raw_sid = uuid.UUID(raw_sid)
            except ValueError:
                raw_sid = None
        ev = SecurityEvent(
            source_id=raw_sid or default_source.id,
            event_type=item["event_type"],
            severity=item["severity"],
            timestamp=item["timestamp"],
            source_ip=item.get("source_ip"),
            dest_ip=item.get("dest_ip"),
            user_name=item.get("user_name"),
            raw_data=item["raw_data"],
            normalized_data=item["normalized_data"],
        )
        db.add(ev)
        created_events.append(ev)

    await db.flush()

    # Load recent 60-minute historical events for stateful rule correlation
    lookback = datetime.now(timezone.utc) - timedelta(minutes=60)
    new_ids = {ev.id for ev in created_events}
    hist_result = await db.execute(
        select(SecurityEvent)
        .where(SecurityEvent.timestamp >= lookback)
        .order_by(SecurityEvent.timestamp.asc())
    )
    historical_events = [
        ev for ev in hist_result.scalars().all() if ev.id not in new_ids
    ]

    # Run ML anomaly detection
    anomalies = anomaly_detector.detect_anomalies(
        new_events=created_events,
        historical_events=historical_events,
    )
    anomaly_by_event_id: Dict[uuid.UUID, Dict[str, Any]] = {
        item["event"].id: item for item in anomalies
    }

    # Run rule-based threat detection
    detections = threat_detector.evaluate_events(
        new_events=created_events,
        historical_events=historical_events,
    )

    created_alerts: List[Alert] = []
    alerted_event_ids = set()

    for det in detections:
        anom_info = anomaly_by_event_id.get(det.event.id)
        anom_score = anom_info["anomaly_score"] if anom_info else 0.0
        risk = risk_scorer.calculate_risk_score(
            event=det.event,
            rule_key=det.rule_key,
            event_frequency=det.event_frequency,
            anomaly_score=anom_score,
        )
        alert = Alert(
            event_id=det.event.id,
            rule_name=det.rule_name,
            severity=det.severity,
            risk_score=risk,
            mitre_tactic=det.mitre_tactic,
            mitre_technique=det.mitre_technique,
            status=AlertStatus.NEW,
        )
        db.add(alert)
        created_alerts.append(alert)
        alerted_event_ids.add(det.event.id)

    # Also raise ML anomaly alerts for anomalous events that didn't match a static rule
    ml_mitre = get_mitre_mapping("ml_behavioral_anomaly")
    for anom in anomalies:
        ev = anom["event"]
        if ev.id in alerted_event_ids:
            continue
        risk = risk_scorer.calculate_risk_score(
            event=ev,
            rule_key="ml_behavioral_anomaly",
            event_frequency=1,
            anomaly_score=anom["anomaly_score"],
        )
        alert = Alert(
            event_id=ev.id,
            rule_name=ml_mitre["rule_name"],
            severity=ml_mitre["severity"],
            risk_score=risk,
            mitre_tactic=ml_mitre["tactic"],
            mitre_technique=ml_mitre["technique"],
            status=AlertStatus.NEW,
        )
        db.add(alert)
        created_alerts.append(alert)

    await db.commit()
    for ev in created_events:
        await db.refresh(ev)
    for al in created_alerts:
        await db.refresh(al)

    return LogUploadResponse(
        ingested_count=len(created_events),
        alerts_generated=len(created_alerts),
        anomalies_detected=len(anomalies),
        events=[SecurityEventResponse.model_validate(ev) for ev in created_events],
        alerts=[AlertResponse.model_validate(al) for al in created_alerts],
    )


@router.get(
    "",
    response_model=PaginatedEventsResponse,
    summary="List security events with pagination and filtering",
)
async def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    event_type: Optional[str] = None,
    severity: Optional[Severity] = None,
    source_ip: Optional[str] = None,
    dest_ip: Optional[str] = None,
    user_name: Optional[str] = None,
    source_id: Optional[uuid.UUID] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    search: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PaginatedEventsResponse:
    """Return paginated security events matching optional filter criteria."""
    filters = []
    if event_type:
        filters.append(SecurityEvent.event_type == event_type)
    if severity:
        filters.append(SecurityEvent.severity == severity)
    if source_ip:
        filters.append(SecurityEvent.source_ip == source_ip)
    if dest_ip:
        filters.append(SecurityEvent.dest_ip == dest_ip)
    if user_name:
        filters.append(SecurityEvent.user_name == user_name)
    if source_id:
        filters.append(SecurityEvent.source_id == source_id)
    if start_time:
        filters.append(SecurityEvent.timestamp >= start_time)
    if end_time:
        filters.append(SecurityEvent.timestamp <= end_time)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                SecurityEvent.event_type.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
                SecurityEvent.dest_ip.ilike(pattern),
                SecurityEvent.user_name.ilike(pattern),
            )
        )

    count_query = select(func.count()).select_from(SecurityEvent)
    items_query = select(SecurityEvent)
    if filters:
        where_clause = and_(*filters)
        count_query = count_query.where(where_clause)
        items_query = items_query.where(where_clause)

    total = (await db.execute(count_query)).scalar_one()

    offset = (page - 1) * page_size
    items_query = (
        items_query.order_by(
            desc(SecurityEvent.timestamp), desc(SecurityEvent.created_at)
        )
        .offset(offset)
        .limit(page_size)
    )
    rows = (await db.execute(items_query)).scalars().all()
    pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    return PaginatedEventsResponse(
        items=[SecurityEventResponse.model_validate(ev) for ev in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/{event_id}",
    response_model=SecurityEventResponse,
    summary="Retrieve a specific security event by ID",
)
async def get_event(
    event_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> SecurityEventResponse:
    """Fetch a single normalized security event."""
    result = await db.execute(
        select(SecurityEvent).where(SecurityEvent.id == event_id)
    )
    event = result.scalar_one_or_none()
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"SecurityEvent '{event_id}' not found.",
        )
    return SecurityEventResponse.model_validate(event)
