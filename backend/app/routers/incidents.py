from datetime import datetime, timezone
import math
from typing import List, Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import and_, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.models.incident import Incident, IncidentStatus
from app.models.incident_event import IncidentEvent
from app.models.response_action import ResponseAction, ResponseActionStatus
from app.models.security_event import SecurityEvent, Severity
from app.models.user import User, UserRole
from app.schemas.incident import (
    IncidentCreate,
    IncidentEventLink,
    IncidentResponse,
    IncidentUpdate,
    PaginatedIncidentsResponse,
    ResponseActionCreate,
    ResponseActionResponse,
)
from app.services.auth import get_current_user, require_roles
from app.services.response_automation import (
    SUPPORTED_RESPONSE_ACTIONS,
    response_automation,
)

router = APIRouter(tags=["Incidents"])


def _serialize_incident(incident: Incident) -> IncidentResponse:
    return IncidentResponse(
        id=incident.id,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        assigned_to=incident.assigned_to,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        event_ids=[link.event_id for link in incident.event_links],
        response_actions=[
            ResponseActionResponse.model_validate(act)
            for act in incident.response_actions
        ],
    )


async def _get_incident_or_404(
    db: AsyncSession, incident_id: uuid.UUID
) -> Incident:
    result = await db.execute(
        select(Incident)
        .options(
            selectinload(Incident.event_links),
            selectinload(Incident.response_actions),
        )
        .where(Incident.id == incident_id)
    )
    incident = result.scalar_one_or_none()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return incident


@router.post(
    "/incidents",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new security incident",
)
async def create_incident(
    payload: IncidentCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> IncidentResponse:
    """Create an incident and optionally link initial security events."""
    if payload.assigned_to is not None:
        user_res = await db.execute(select(User).where(User.id == payload.assigned_to))
        if user_res.scalar_one_or_none() is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Assigned user '{payload.assigned_to}' not found.",
            )

    incident = Incident(
        title=payload.title.strip(),
        description=payload.description,
        severity=payload.severity,
        status=payload.status,
        assigned_to=payload.assigned_to,
    )
    db.add(incident)
    await db.flush()

    if payload.event_ids:
        unique_ids = list(dict.fromkeys(payload.event_ids))
        ev_res = await db.execute(
            select(SecurityEvent.id).where(SecurityEvent.id.in_(unique_ids))
        )
        found_ids = set(ev_res.scalars().all())
        missing = [str(eid) for eid in unique_ids if eid not in found_ids]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Security events not found: {', '.join(missing)}",
            )
        for eid in unique_ids:
            db.add(IncidentEvent(incident_id=incident.id, event_id=eid))

    await db.commit()
    hydrated = await _get_incident_or_404(db, incident.id)
    return _serialize_incident(hydrated)


@router.get(
    "/incidents",
    response_model=PaginatedIncidentsResponse,
    summary="List security incidents with pagination and filtering",
)
async def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    status_filter: Optional[IncidentStatus] = Query(default=None, alias="status"),
    severity: Optional[Severity] = None,
    assigned_to: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PaginatedIncidentsResponse:
    """Return paginated security incidents with linked event IDs and actions."""
    filters = []
    if status_filter is not None:
        filters.append(Incident.status == status_filter)
    if severity is not None:
        filters.append(Incident.severity == severity)
    if assigned_to is not None:
        filters.append(Incident.assigned_to == assigned_to)

    count_query = select(func.count()).select_from(Incident)
    items_query = select(Incident).options(
        selectinload(Incident.event_links),
        selectinload(Incident.response_actions),
    )
    if filters:
        where_clause = and_(*filters)
        count_query = count_query.where(where_clause)
        items_query = items_query.where(where_clause)

    total = (await db.execute(count_query)).scalar_one()

    offset = (page - 1) * page_size
    rows = (
        (
            await db.execute(
                items_query.order_by(
                    desc(Incident.updated_at), desc(Incident.created_at)
                )
                .offset(offset)
                .limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    return PaginatedIncidentsResponse(
        items=[_serialize_incident(inc) for inc in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentResponse,
    summary="Retrieve incident details",
)
async def get_incident(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> IncidentResponse:
    """Fetch a single incident with linked events and response actions."""
    incident = await _get_incident_or_404(db, incident_id)
    return _serialize_incident(incident)


@router.put(
    "/incidents/{incident_id}",
    response_model=IncidentResponse,
    summary="Update a security incident",
)
async def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> IncidentResponse:
    """Modify incident metadata, severity, assignee, or lifecycle status."""
    incident = await _get_incident_or_404(db, incident_id)

    if payload.assigned_to is not None:
        user_res = await db.execute(select(User).where(User.id == payload.assigned_to))
        if user_res.scalar_one_or_none() is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Assigned user '{payload.assigned_to}' not found.",
            )
        incident.assigned_to = payload.assigned_to

    if payload.title is not None:
        incident.title = payload.title.strip()
    if payload.description is not None:
        incident.description = payload.description
    if payload.severity is not None:
        incident.severity = payload.severity
    if payload.status is not None:
        incident.status = payload.status

    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    hydrated = await _get_incident_or_404(db, incident.id)
    return _serialize_incident(hydrated)


@router.delete(
    "/incidents/{incident_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a security incident",
)
async def delete_incident(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN)),
) -> Response:
    """Delete an incident and cascade remove its links and response actions."""
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    await db.delete(incident)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/incidents/{incident_id}/events",
    response_model=IncidentResponse,
    summary="Link security events to an incident",
)
async def link_incident_events(
    incident_id: uuid.UUID,
    payload: IncidentEventLink,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> IncidentResponse:
    """Attach one or more existing security events to an incident."""
    incident = await _get_incident_or_404(db, incident_id)
    unique_ids = list(dict.fromkeys(payload.event_ids))

    ev_res = await db.execute(
        select(SecurityEvent.id).where(SecurityEvent.id.in_(unique_ids))
    )
    found_ids = set(ev_res.scalars().all())
    missing = [str(eid) for eid in unique_ids if eid not in found_ids]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security events not found: {', '.join(missing)}",
        )

    existing_links = {link.event_id for link in incident.event_links}
    for eid in unique_ids:
        if eid not in existing_links:
            db.add(IncidentEvent(incident_id=incident.id, event_id=eid))

    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    hydrated = await _get_incident_or_404(db, incident.id)
    return _serialize_incident(hydrated)


@router.post(
    "/incidents/{incident_id}/actions",
    response_model=ResponseActionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a pending SOAR response action for an incident",
)
async def create_response_action(
    incident_id: uuid.UUID,
    payload: ResponseActionCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> ResponseActionResponse:
    """Propose a containment action requiring analyst/admin approval."""
    res = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = res.scalar_one_or_none()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    action_type = payload.action_type.strip().lower()
    if action_type not in SUPPORTED_RESPONSE_ACTIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported action_type '{payload.action_type}'. "
                f"Allowed: {sorted(SUPPORTED_RESPONSE_ACTIONS)}"
            ),
        )

    action = ResponseAction(
        incident_id=incident.id,
        action_type=action_type,
        target=payload.target.strip(),
        parameters=payload.parameters,
        status=ResponseActionStatus.PENDING,
    )
    db.add(action)
    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(action)
    return ResponseActionResponse.model_validate(action)


@router.put(
    "/actions/{action_id}/approve",
    response_model=ResponseActionResponse,
    summary="Approve and execute a pending SOAR response action",
)
@router.put(
    "/incidents/actions/{action_id}/approve",
    response_model=ResponseActionResponse,
    include_in_schema=False,
)
async def approve_response_action(
    action_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
) -> ResponseActionResponse:
    """Approve a pending response action and execute automated containment."""
    result = await db.execute(
        select(ResponseAction).where(ResponseAction.id == action_id)
    )
    action = result.scalar_one_or_none()
    if action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ResponseAction '{action_id}' not found.",
        )

    if action.status == ResponseActionStatus.EXECUTED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Response action has already been executed.",
        )

    action.approved_by = current_user.id
    action.status = ResponseActionStatus.APPROVED
    response_automation.execute_action(action)

    await db.commit()
    await db.refresh(action)
    return ResponseActionResponse.model_validate(action)
