import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    MONGODB_URI: str = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
    DATABASE_NAME: str = os.getenv("DATABASE_NAME", "vulnora_ai_db")
    JWT_SECRET: str = os.getenv("JWT_SECRET", "vulnora_dev_secret_key_change_me")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))
    CORS_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
        if origin.strip()
    ]
    _raw_ai_url: str = os.getenv("AI_INFERENCE_URL", "").strip()
    AI_INFERENCE_URL: str = (
        _raw_ai_url if _raw_ai_url.startswith(("http://", "https://")) else ""
    )
    AI_INFERENCE_API_KEY: str = os.getenv("AI_INFERENCE_API_KEY", "").strip()
    AI_MODEL_NAME: str = os.getenv("AI_MODEL_NAME", "vulnora-qwen2.5-coder-3b-lora")

settings = Settings()
