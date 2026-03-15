"""
Aegis AI — Application Configuration

Loads environment variables via pydantic-settings and provides
a singleton `settings` object used across the entire backend.
"""

from pydantic_settings import BaseSettings
from typing import List


class Settings(BaseSettings):
    """Central configuration loaded from environment variables / .env file."""

    # ── MongoDB ──────────────────────────────────────────────
    MONGO_URL: str = "mongodb://localhost:27017/ai_governance"

    # ── JWT ──────────────────────────────────────────────────
    JWT_SECRET: str = "change-this-to-a-strong-random-secret-minimum-32-chars"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 10080  # 7 days

    # ── Superagent ───────────────────────────────────────────
    SUPERAGENT_API_KEY: str = ""
    SUPERAGENT_BASE_URL: str = "https://api.superagent.ai/v1"

    # ── CORS ─────────────────────────────────────────────────
    ALLOWED_ORIGINS: str = "http://localhost:3000,chrome-extension://*"

    # ── App ──────────────────────────────────────────────────
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"

    @property
    def cors_origins(self) -> List[str]:
        """Parse comma-separated ALLOWED_ORIGINS into a list."""
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",")]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


# Singleton — import this everywhere
settings = Settings()
