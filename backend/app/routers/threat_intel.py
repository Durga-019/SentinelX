from datetime import datetime
import math
from typing import Any, Dict, List, Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.threat_indicator import IndicatorType, ThreatIndicator
from app.models.user import User
from app.services.auth import get_current_user
from app.services.ip_intelligence import ip_intelligence_service

router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])


class ThreatIndicatorResponse(BaseModel):
    """Serialized threat intelligence indicator."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    indicator_type: IndicatorType
    value: str
    reputation_score: int
    source: str
    tags: List[str]
    first_seen: datetime
    last_seen: datetime


class PaginatedIndicatorsResponse(BaseModel):
    """Paginated list of threat indicators."""

    items: List[ThreatIndicatorResponse]
    total: int
    page: int
    page_size: int
    pages: int


@router.get(
    "/ip/{ip}",
    summary="Lookup IP reputation, geolocation, and threat intelligence",
)
async def lookup_ip_reputation(
    ip: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Return enriched reputation and geolocation telemetry for an IP address."""
    result = await db.execute(
        select(ThreatIndicator).where(
            and_(
                ThreatIndicator.indicator_type == IndicatorType.IP,
                ThreatIndicator.value == ip.strip(),
            )
        )
    )
    indicator = result.scalar_one_or_none()

    try:
        intel = ip_intelligence_service.lookup_ip(ip.strip(), db_indicator=indicator)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if indicator is not None:
        intel["indicator_id"] = str(indicator.id)
        intel["first_seen"] = indicator.first_seen.isoformat()
        intel["last_seen"] = indicator.last_seen.isoformat()
    return intel


@router.get(
    "/indicators",
    response_model=PaginatedIndicatorsResponse,
    summary="List known Threat Intelligence indicators (IoCs)",
)
async def list_threat_indicators(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    indicator_type: Optional[IndicatorType] = None,
    min_score: Optional[int] = Query(default=None, ge=0, le=100),
    search: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PaginatedIndicatorsResponse:
    """Query stored IoCs with optional filtering by indicator type, score, or value."""
    filters = []
    if indicator_type is not None:
        filters.append(ThreatIndicator.indicator_type == indicator_type)
    if min_score is not None:
        filters.append(ThreatIndicator.reputation_score >= min_score)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                ThreatIndicator.value.ilike(pattern),
                ThreatIndicator.source.ilike(pattern),
            )
        )

    count_query = select(func.count()).select_from(ThreatIndicator)
    items_query = select(ThreatIndicator)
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
                    desc(ThreatIndicator.reputation_score),
                    desc(ThreatIndicator.last_seen),
                )
                .offset(offset)
                .limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    return PaginatedIndicatorsResponse(
        items=[ThreatIndicatorResponse.model_validate(item) for item in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )
