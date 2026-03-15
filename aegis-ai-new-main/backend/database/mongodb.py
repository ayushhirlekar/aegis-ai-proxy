"""
Aegis AI — MongoDB Connection Module

Provides an async MongoDB client using Motor, with startup/shutdown
lifecycle hooks for FastAPI.  Import `db` to access collections.
"""

from motor.motor_asyncio import AsyncIOMotorClient
from config.settings import settings

# ── Module-level handles (populated on startup) ─────────────
client: AsyncIOMotorClient = None  # type: ignore[assignment]
db = None  # will hold the database reference


async def connect_to_mongo() -> None:
    """Open the Motor client and select the ai_governance database."""
    global client, db

    mongo_host = settings.MONGO_URL.split("@")[-1] if "@" in settings.MONGO_URL else settings.MONGO_URL
    print(f"[MongoDB] Connecting to {mongo_host} ...")

    client = AsyncIOMotorClient(
        settings.MONGO_URL,
        serverSelectionTimeoutMS=3000,  # don't hang if Mongo is down
    )
    db = client.ai_governance

    try:
        # Quick connectivity check
        await client.admin.command("ping")

        # ── Ensure required indexes exist ────────────────────
        await db.activity_logs.create_index("user_id")
        await db.activity_logs.create_index("timestamp")
        await db.activity_logs.create_index("risk_score")
        await db.activity_logs.create_index(
            "ttl_expires_at", expireAfterSeconds=0  # TTL auto-delete
        )

        # Users
        await db.users.create_index("user_id", unique=True)
        await db.users.create_index("email", unique=True)

        print("[MongoDB] Connected successfully ✓")
    except Exception as exc:
        print(f"[MongoDB] ⚠️  Could not connect: {exc}")
        print("[MongoDB] Server will start, but DB operations will fail until MongoDB is available.")


async def close_mongo_connection() -> None:
    """Cleanly shut down the Motor client."""
    global client
    if client:
        client.close()
        print("[MongoDB] Connection closed.")
