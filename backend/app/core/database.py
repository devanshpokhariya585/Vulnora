from motor.motor_asyncio import AsyncIOMotorClient
from app.core.config import settings

class Database:
    client: AsyncIOMotorClient | None = None

db = Database()

async def connect_to_mongo():
    db.client = AsyncIOMotorClient(settings.MONGODB_URI)
    database = db.client[settings.DATABASE_NAME]
    await database.users.create_index("email", unique=True)
    await database.scans.create_index([("user_id", 1), ("created_at", -1)])
    await database.contract_versions.create_index([("user_id", 1), ("contract_family", 1), ("version_number", -1)])
    await database.remediation_patches.create_index([("user_id", 1), ("scan_id", 1), ("created_at", -1)])
    await database.threat_models.create_index([("user_id", 1), ("scan_id", 1), ("created_at", -1)])
    await database.attack_paths.create_index([("user_id", 1), ("scan_id", 1), ("threat_model_id", 1)])
    print(f"Connected to MongoDB database: {settings.DATABASE_NAME}")

async def close_mongo_connection():
    if db.client:
        db.client.close()
        print("Closed MongoDB connection")

def get_database():
    return db.client[settings.DATABASE_NAME]
