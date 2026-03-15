from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException
from datetime import datetime

from models.schemas import AnalyzeRequest, AnalyzeResponse, UserChoiceRequest
from services.analyzer_service import analyze_prompt
from database.mongodb import db

router = APIRouter(prefix="/api/v1", tags=["Analysis & Engine"])

async def save_activity_log(log_doc: dict):
    try:
        await db.activity_logs.insert_one(log_doc)
    except Exception as e:
        print(f"Failed to save activity log: {e}")

@router.post("/analyze-and-mask", response_model=AnalyzeResponse)
async def analyze_and_mask(request: AnalyzeRequest, background_tasks: BackgroundTasks):
    """
    Receives prompt from extension, analyzes via Core Engine, 
    and asynchronously logs the activity.
    """
    result = await analyze_prompt(request)
    
    # Fire and forget activity logging
    dt_now = datetime.utcnow()
    # If the user client sends timestamp as string, parse it or fallback to utcnow
    try:
        ts = datetime.fromisoformat(request.timestamp) if request.timestamp else dt_now
    except ValueError:
        ts = dt_now

    # Privacy-aware storage: don't store full plaintext if risk is low
    stored_original_prompt = result.original_prompt
    if result.risk_score < 80:
        stored_original_prompt = "[PLAINTEXT_DROPPED_BY_PRIVACY_POLICY] Hash: " + str(hash(result.original_prompt))

    log_doc = {
        "id": result.log_id,
        "user_id": request.user_id,
        "platform": request.platform,
        "action": result.action.value,
        "risk_score": result.risk_score,
        "detections": [d.model_dump() for d in result.detections],
        "original_prompt": stored_original_prompt,
        "masked_prompt": result.masked_prompt,
        "timestamp": ts,
        "user_choice": None,
        "reviewed": False,
        "reviewer_notes": None,
        "ttl_expires_at": ts  # Used for MongoDB TTL expiry if configured
    }
    
    background_tasks.add_task(save_activity_log, log_doc)
    
    return result

@router.post("/logs/{log_id}/choice")
async def register_user_choice(log_id: str, request: UserChoiceRequest):
    """
    Called by the browser extension when the user chooses an action from the modal 
    (e.g., SUBMITTED_MASKED, CANCELLED).
    """
    res = await db.activity_logs.update_one(
        {"id": log_id},
        {"$set": {"user_choice": request.user_choice.value}}
    )
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Log not found")
        
    return {"status": "success"}
