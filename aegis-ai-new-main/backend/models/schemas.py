"""
Aegis AI — Pydantic Schemas

Request / response models used across all API endpoints.
Keeps validation rules in one place so routes stay thin.
"""

from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime
from enum import Enum


# ── Enums ────────────────────────────────────────────────────

class ActionType(str, Enum):
    ALLOW = "ALLOW"
    OFFER_MASKED = "OFFER_MASKED"
    BLOCK = "BLOCK"


class UserChoiceType(str, Enum):
    CANCELLED = "CANCELLED"
    SUBMITTED_ORIGINAL = "SUBMITTED_ORIGINAL"
    SUBMITTED_MASKED = "SUBMITTED_MASKED"


class DetectionType(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    API_KEY = "api_key"
    AWS_CREDENTIALS = "aws_credentials"
    PASSWORD = "password"
    FINANCIAL = "financial"
    INTERNAL_URL = "internal_url"
    IP_ADDRESS = "ip_address"
    CUSTOM = "custom"


# ── Detection Sub-Model ─────────────────────────────────────

class DetectionItem(BaseModel):
    """A single piece of sensitive data found in a prompt."""
    type: str
    value: str
    masked: str
    position: Optional[dict] = None  # {"start": int, "end": int}


# ── Analysis Request / Response ──────────────────────────────

class AnalyzeRequest(BaseModel):
    """POST /api/v1/analyze-and-mask  →  request body."""
    user_id: str = Field(..., min_length=1, max_length=100)
    platform: str = Field(default="chatgpt", max_length=50)
    prompt: str = Field(..., min_length=1, max_length=50000)
    url: Optional[str] = None
    timestamp: Optional[str] = None


class AnalyzeResponse(BaseModel):
    """POST /api/v1/analyze-and-mask  →  response body."""
    action: ActionType
    original_prompt: str
    masked_prompt: str
    risk_score: int = Field(ge=0, le=100)
    detections: List[DetectionItem]
    log_id: Optional[str] = None


# ── User Choice Callback ────────────────────────────────────

class UserChoiceRequest(BaseModel):
    """POST /api/v1/logs/{id}/choice  →  request body."""
    user_choice: UserChoiceType


# ── Auth Models ──────────────────────────────────────────────

class RegisterRequest(BaseModel):
    """POST /api/v1/auth/register  →  request body."""
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=1, max_length=100)
    role: str = Field(default="admin", max_length=20)


class LoginRequest(BaseModel):
    """POST /api/v1/auth/login  →  request body."""
    email: str
    password: str


class TokenResponse(BaseModel):
    """JWT token returned after successful authentication."""
    access_token: str
    token_type: str = "bearer"
    user: dict


# ── Dashboard Stats ─────────────────────────────────────────

class DashboardStatsResponse(BaseModel):
    """GET /api/v1/dashboard/stats  →  response."""
    total_prompts_24h: int = 0
    masked_count: int = 0
    blocked_count: int = 0
    allowed_count: int = 0
    avg_risk_score: float = 0.0


# ── Activity Log (Read) ─────────────────────────────────────

class ActivityLogResponse(BaseModel):
    """Single activity log entry for the dashboard."""
    id: str
    user_id: str
    platform: str
    action: str
    user_choice: Optional[str] = None
    risk_score: int
    detections: List[DetectionItem]
    masked_prompt: Optional[str] = None
    timestamp: datetime
    reviewed: bool = False
    reviewer_notes: Optional[str] = None


# ── Health Check ─────────────────────────────────────────────

class HealthResponse(BaseModel):
    """GET /api/v1/health  →  response."""
    status: str = "ok"
    version: str = "1.0.0"
    environment: str = "development"
    database: str = "disconnected"
