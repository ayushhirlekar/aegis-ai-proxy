"""
Aegis AI — FastAPI Application Entry Point

Run with:
    uvicorn main:app --reload --port 8000
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config.settings import settings
from database.mongodb import connect_to_mongo, close_mongo_connection, db
from models.schemas import HealthResponse


# ── Lifespan (startup / shutdown) ────────────────────────────

@asynccontextmanager
async def lifespan(application: FastAPI):
    """Manage async resources (MongoDB connection) across app lifetime."""
    await connect_to_mongo()
    yield
    await close_mongo_connection()


# ── App Instance ─────────────────────────────────────────────

app = FastAPI(
    title="Aegis AI — Shadow AI Monitoring API",
    description="Enterprise AI governance platform preventing sensitive data leakage to AI tools.",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)


# ── CORS Middleware ──────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Health Check ─────────────────────────────────────────────

@app.get("/api/v1/health", response_model=HealthResponse, tags=["System"])
async def health_check():
    """Returns API status, version, and database connectivity."""
    db_status = "disconnected"
    if db is not None:
        try:
            await db.command("ping")
            db_status = "connected"
        except Exception:
            db_status = "error"

    return HealthResponse(
        status="ok",
        version="1.0.0",
        environment=settings.ENVIRONMENT,
        database=db_status,
    )


from routes import auth, analyze, dashboard

# ── Root Redirect ────────────────────────────────────────────

@app.get("/", tags=["System"])
async def root():
    """Redirect to API documentation."""
    return {
        "message": "Aegis AI API is running",
        "docs": "/docs",
        "health": "/api/v1/health",
    }

# ── Route Registration ───────────────────────────────────────

app.include_router(auth.router)
app.include_router(analyze.router)
app.include_router(dashboard.router)
