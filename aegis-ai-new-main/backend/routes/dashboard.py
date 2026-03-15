from fastapi import APIRouter, Depends
from typing import List, Any
from datetime import datetime, timedelta
from models.schemas import DashboardStatsResponse, ActivityLogResponse
from database.mongodb import db
from middleware.auth import get_current_user

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard Data"])

@router.get("/stats", response_model=DashboardStatsResponse)
async def get_dashboard_stats(current_user: dict = Depends(get_current_user)):
    """
    Returns 24-hour analytics for the admin dashboard.
    """
    yesterday = datetime.utcnow() - timedelta(days=1)
    
    pipeline = [
        {"$match": {"timestamp": {"$gte": yesterday}}},
        {"$group": {
            "_id": None,
            "total": {"$sum": 1},
            "masked": {"$sum": {"$cond": [{"$eq": ["$action", "OFFER_MASKED"]}, 1, 0]}},
            "blocked": {"$sum": {"$cond": [{"$eq": ["$action", "BLOCK"]}, 1, 0]}},
            "allowed": {"$sum": {"$cond": [{"$eq": ["$action", "ALLOW"]}, 1, 0]}},
            "avg_risk": {"$avg": "$risk_score"}
        }}
    ]
    
    cursor = db.activity_logs.aggregate(pipeline)
    result = await cursor.to_list(length=1)
    
    if not result:
        return DashboardStatsResponse()
        
    data = result[0]
    return DashboardStatsResponse(
        total_prompts_24h=data.get("total", 0),
        masked_count=data.get("masked", 0),
        blocked_count=data.get("blocked", 0),
        allowed_count=data.get("allowed", 0),
        avg_risk_score=data.get("avg_risk", 0.0)
    )

@router.get("/logs", response_model=List[ActivityLogResponse])
async def get_activity_logs(limit: int = 50, current_user: dict = Depends(get_current_user)):
    """
    Returns the most recent activity logs for table display.
    """
    cursor = db.activity_logs.find().sort("timestamp", -1).limit(limit)
    logs = await cursor.to_list(length=limit)
    
    return logs


from pydantic import BaseModel
from fastapi import HTTPException
from fastapi.responses import PlainTextResponse
import csv
import io

class ReviewLogRequest(BaseModel):
    notes: str

@router.patch("/logs/{log_id}/review")
async def review_log(log_id: str, request: ReviewLogRequest, current_user: dict = Depends(get_current_user)):
    """
    Admin workflow to mark a risky prompt log as reviewed and attach notes.
    """
    result = await db.activity_logs.update_one(
        {"id": log_id},
        {"$set": {"reviewed": True, "reviewer_notes": request.notes}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Log not found")
        
    return {"status": "success", "message": "Log marked as reviewed"}


@router.get("/logs/export/csv")
async def export_logs_csv(current_user: dict = Depends(get_current_user)):
    """
    Exports recent activity logs to CSV format for external SIEM/compliance reporting.
    """
    cursor = db.activity_logs.find().sort("timestamp", -1).limit(1000)
    logs = await cursor.to_list(length=1000)
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Header
    writer.writerow([
        "ID", "Timestamp", "User ID", "Platform", "Action", 
        "User Choice", "Risk Score", "Reviewed"
    ])
    
    for log in logs:
        writer.writerow([
            log.get("id"),
            log.get("timestamp"),
            log.get("user_id"),
            log.get("platform"),
            log.get("action"),
            log.get("user_choice", "N/A"),
            log.get("risk_score"),
            log.get("reviewed", False)
        ])
    
    headers = {
        "Content-Disposition": "attachment; filename=aegis_ai_logs.csv",
        "Content-Type": "text/csv"
    }
    return PlainTextResponse(content=output.getvalue(), headers=headers)

