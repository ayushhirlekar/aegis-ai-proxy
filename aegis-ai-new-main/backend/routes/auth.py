from fastapi import APIRouter, HTTPException, Depends, status
from models.schemas import RegisterRequest, LoginRequest, TokenResponse
from services.auth_service import get_password_hash, verify_password, create_access_token
from database.mongodb import db
from datetime import datetime
import uuid

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(request: RegisterRequest):
    # Check if user already exists
    existing_user = await db.users.find_one({"email": request.email})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")
        
    # Create new user document
    user_doc = {
        "user_id": f"usr_{uuid.uuid4().hex[:12]}",
        "email": request.email,
        "full_name": request.full_name,
        "hashed_password": get_password_hash(request.password),
        "role": request.role,
        "created_at": datetime.utcnow()
    }
    
    await db.users.insert_one(user_doc)
    
    # Generate JWT token
    user_info = {"id": user_doc["user_id"], "email": user_doc["email"], "role": user_doc["role"], "full_name": user_doc["full_name"]}
    access_token = create_access_token(data={"sub": user_doc["email"], "id": user_doc["user_id"], "role": user_doc["role"]})
    
    return TokenResponse(access_token=access_token, user=user_info)


@router.post("/login", response_model=TokenResponse)
async def login(request: LoginRequest):
    # Verify user and password
    user_doc = await db.users.find_one({"email": request.email})
    if not user_doc or not verify_password(request.password, user_doc["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
        
    # Generate JWT token
    user_info = {"id": user_doc["user_id"], "email": user_doc["email"], "role": user_doc["role"], "full_name": user_doc["full_name"]}
    access_token = create_access_token(data={"sub": user_doc["email"], "id": user_doc["user_id"], "role": user_doc["role"]})
    
    return TokenResponse(access_token=access_token, user=user_info)
