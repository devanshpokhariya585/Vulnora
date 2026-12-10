import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.core.database import connect_to_mongo, close_mongo_connection
from app.api import auth, scans, dashboard, autofix, threat_model

logger = logging.getLogger("vulnora.security")

INSECURE_DEFAULT_SECRETS = {
    "vulnora_dev_secret_key_change_me",
    "change_this_to_a_long_random_secret_key_in_production",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.JWT_SECRET in INSECURE_DEFAULT_SECRETS or len(settings.JWT_SECRET) < 32:
        logger.warning(
            "SECURITY WARNING: JWT_SECRET is using a weak or default placeholder value. "
            "Set a strong 32+ character JWT_SECRET in backend/.env before production deployment."
        )
    await connect_to_mongo()
    yield
    await close_mongo_connection()


app = FastAPI(
    title="Vulnora AI API",
    description="AI-Powered Smart Contract Security and Risk Analysis Platform",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-XSS-Protection"] = "0"
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(dashboard.router)
app.include_router(autofix.router)
app.include_router(threat_model.router)


@app.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "service": "Vulnora AI API",
        "ai_model": settings.AI_MODEL_NAME,
    }
