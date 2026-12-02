from contextlib import asynccontextmanager
import logging
from typing import Dict

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import close_db, init_db
from app.routers import alerts, auth, dashboard, events, incidents, threat_intel
from app.services.anomaly_detector import anomaly_detector

logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinelx.api")


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Manage database schema initialization and ML model readiness on startup/shutdown."""
    logger.info("Starting SentinelX backend (%s)...", settings.ENVIRONMENT)
    if settings.AUTO_CREATE_TABLES:
        await init_db()
        logger.info("Database tables verified/initialized.")
    anomaly_detector.model.ensure_trained()
    logger.info("Anomaly detection model ready.")
    yield
    await close_db()
    logger.info("SentinelX backend shutdown complete.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=settings.APP_DESCRIPTION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount primary API routes under configured prefix (e.g. /api/v1)
for api_router in (
    auth.router,
    events.router,
    alerts.router,
    incidents.router,
    dashboard.router,
    threat_intel.router,
):
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    # Also mount root-level aliases (excluded from OpenAPI to avoid duplicate docs)
    app.include_router(api_router, include_in_schema=False)


@app.get("/", tags=["System"])
async def root() -> Dict[str, str]:
    """Return service metadata."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "operational",
        "docs": "/docs",
    }


@app.get("/health", tags=["System"])
async def health_check() -> Dict[str, object]:
    """Return application health and ML readiness status."""
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "ml_model_ready": anomaly_detector.model.is_trained,
    }
