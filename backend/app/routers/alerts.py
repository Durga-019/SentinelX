from datetime import datetime, timezone
import math
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.models.alert import Alert, AlertStatus
from app.models.security_event import Severity
from app.models.user import User, UserRole
from app.schemas.alert import (
    AlertExplainResponse,
    AlertResponse,
    AlertUpdate,
    PaginatedAlertsResponse,
)
from app.services.ai_assistant import ai_assistant
from app.services.auth import get_current_user, require_roles

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get(
    "",
    response_model=PaginatedAlertsResponse,
    summary="List security alerts with pagination and filtering",
)
async def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    status_filter: Optional[AlertStatus] = Query(default=None, alias="status"),
    severity: Optional[Severity] = None,
    rule_name: Optional[str] = None,
    assigned_to: Optional[uuid.UUID] = None,
    min_risk_score: Optional[int] = Query(default=None, ge=0, le=100),
    mitre_tactic: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PaginatedAlertsResponse:
    """Return paginated security alerts filtered by triage state, severity, and score."""
    filters = []
    if status_filter is not None:
        filters.append(Alert.status == status_filter)
    if severity is not None:
        filters.append(Alert.severity == severity)
    if rule_name:
        filters.append(Alert.rule_name.ilike(f"%{rule_name.strip()}%"))
    if assigned_to is not None:
        filters.append(Alert.assigned_to == assigned_to)
    if min_risk_score is not None:
        filters.append(Alert.risk_score >= min_risk_score)
    if mitre_tactic:
        filters.append(Alert.mitre_tactic.ilike(f"%{mitre_tactic.strip()}%"))

    count_query = select(func.count()).select_from(Alert)
    items_query = select(Alert)
    if filters:
        where_clause = and_(*filters)
        count_query = count_query.where(where_clause)
        items_query = items_query.where(where_clause)

    total = (await db.execute(count_query)).scalar_one()

    offset = (page - 1) * page_size
    rows = (
        (
            await db.execute(
                items_query.order_by(desc(Alert.created_at), desc(Alert.risk_score))
                .offset(offset)
                .limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    return PaginatedAlertsResponse(
        items=[AlertResponse.model_validate(al) for al in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/{alert_id}",
    response_model=AlertResponse,
    summary="Retrieve a specific alert by ID",
)
async def get_alert(
    alert_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> AlertResponse:
    """Fetch a single security alert."""
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )
    return AlertResponse.model_validate(alert)


@router.put(
    "/{alert_id}",
    response_model=AlertResponse,
    summary="Update alert status or assignment",
)
async def update_alert(
    alert_id: uuid.UUID,
    payload: AlertUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> AlertResponse:
    """Update triage status, assigned analyst, or stored explanation on an alert."""
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )

    if payload.assigned_to is not None:
        user_res = await db.execute(select(User).where(User.id == payload.assigned_to))
        if user_res.scalar_one_or_none() is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Assigned user '{payload.assigned_to}' not found.",
            )
        alert.assigned_to = payload.assigned_to

    if payload.status is not None:
        alert.status = payload.status
    if payload.ai_explanation is not None:
        alert.ai_explanation = payload.ai_explanation

    await db.commit()
    await db.refresh(alert)
    return AlertResponse.model_validate(alert)


@router.post(
    "/{alert_id}/explain",
    response_model=AlertExplainResponse,
    summary="Generate AI-powered threat analysis explanation for an alert",
)
async def explain_alert(
    alert_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> AlertExplainResponse:
    """Generate and persist a structured SOC analyst explanation for an alert."""
    result = await db.execute(
        select(Alert).options(selectinload(Alert.event)).where(Alert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )

    explanation = ai_assistant.generate_alert_explanation(alert=alert, event=alert.event)
    alert.ai_explanation = explanation
    await db.commit()
    await db.refresh(alert)

    return AlertExplainResponse(
        alert_id=alert.id,
        rule_name=alert.rule_name,
        explanation=explanation,
        generated_at=datetime.now(timezone.utc),
    )
