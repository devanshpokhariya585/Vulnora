from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request, status, Depends
from pymongo.errors import DuplicateKeyError
from app.core.database import get_database
from app.core.rate_limit import check_rate_limit
from app.core.security import hash_password, verify_password, create_access_token, get_current_user
from app.schemas.models import UserRegister, UserLogin, TokenResponse, UserResponse

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _client_key(request: Request, action: str) -> str:
    ip = request.client.host if request.client else "unknown"
    return f"auth:{action}:{ip}"


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: UserRegister, request: Request):
    check_rate_limit(_client_key(request, "register"), limit=10, window_seconds=60)
    db = get_database()
    user_doc = {
        "name": payload.name.strip(),
        "email": payload.email.lower().strip(),
        "password_hash": hash_password(payload.password),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        result = await db.users.insert_one(user_doc)
    except DuplicateKeyError:
        raise HTTPException(status_code=400, detail="An account with this email already exists")

    user_id = str(result.inserted_id)
    token = create_access_token({"sub": user_id})
    return TokenResponse(
        access_token=token,
        user=UserResponse(id=user_id, name=user_doc["name"], email=user_doc["email"]),
    )


@router.post("/login", response_model=TokenResponse)
async def login(payload: UserLogin, request: Request):
    check_rate_limit(_client_key(request, "login"), limit=15, window_seconds=60)
    db = get_database()
    user = await db.users.find_one({"email": payload.email.lower().strip()})
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    user_id = str(user["_id"])
    token = create_access_token({"sub": user_id})
    return TokenResponse(
        access_token=token,
        user=UserResponse(id=user_id, name=user["name"], email=user["email"]),
    )


@router.get("/me", response_model=UserResponse)
async def me(current_user: dict = Depends(get_current_user)):
    return UserResponse(**current_user)
