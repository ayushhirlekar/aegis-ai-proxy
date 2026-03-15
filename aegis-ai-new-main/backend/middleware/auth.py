from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from services.auth_service import decode_access_token
from database.mongodb import db

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

async def get_current_user(token: str = Depends(oauth2_scheme)):
    """
    Validates the bearer token and returns the current user ID and email.
    Can be injected into any route that requires authentication.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    payload = decode_access_token(token)
    if payload is None:
        raise credentials_exception
        
    user_id: str = payload.get("id")
    email: str = payload.get("sub")
    
    if user_id is None or email is None:
        raise credentials_exception
        
    # Verify user actually exists in DB
    user_doc = await db.users.find_one({"user_id": user_id})
    if not user_doc:
        raise credentials_exception
        
    return {
        "id": user_doc["user_id"], 
        "email": user_doc["email"], 
        "role": user_doc["role"]
    }

async def require_admin(current_user: dict = Depends(get_current_user)):
    """
    Dependency that ensures the current user is an admin.
    """
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requires admin privileges"
        )
    return current_user
