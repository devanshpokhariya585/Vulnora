from datetime import datetime, timezone
from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException

from app.core.database import get_database
from app.core.rate_limit import check_rate_limit
from app.core.security import get_current_user
from app.schemas.models import ThreatModelResponse
from app.services.threat_model_service import generate_threat_model

router = APIRouter(prefix="/api/threat-model", tags=["Threat Modeling"])


@router.post("/generate/{scan_id}", response_model=ThreatModelResponse)
async def create_or_refresh_threat_model(
    scan_id: str,
    current_user: dict = Depends(get_current_user),
):
    check_rate_limit(current_user["id"])
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")

    db = get_database()
    scan = await db.scans.find_one({"_id": ObjectId(scan_id), "user_id": current_user["id"]})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    generated = await generate_threat_model(scan)
    attack_paths_data = generated.pop("attack_paths", [])
    now = datetime.now(timezone.utc).isoformat()

    # Remove previous threat model & attack paths for this scan cleanly so latest model is stored
    await db.threat_models.delete_many({"scan_id": scan_id, "user_id": current_user["id"]})
    await db.attack_paths.delete_many({"scan_id": scan_id, "user_id": current_user["id"]})

    tm_doc = {
        "user_id": current_user["id"],
        "scan_id": scan_id,
        "filename": scan["filename"],
        "created_at": now,
        **generated,
    }
    res = await db.threat_models.insert_one(tm_doc)
    tm_id = str(res.inserted_id)

    stored_paths = []
    for ap in attack_paths_data:
        ap_doc = {
            "user_id": current_user["id"],
            "threat_model_id": tm_id,
            "scan_id": scan_id,
            "created_at": now,
            **ap,
        }
        ap_res = await db.attack_paths.insert_one(ap_doc)
        ap_doc["id"] = str(ap_res.inserted_id)
        ap_doc.pop("_id", None)
        stored_paths.append(ap_doc)

    tm_doc["id"] = tm_id
    tm_doc.pop("_id", None)
    tm_doc["attack_paths"] = stored_paths
    return tm_doc


@router.get("/{scan_id}", response_model=ThreatModelResponse)
async def get_threat_model(
    scan_id: str,
    current_user: dict = Depends(get_current_user),
):
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")

    db = get_database()
    tm_doc = await db.threat_models.find_one(
        {"scan_id": scan_id, "user_id": current_user["id"]},
        sort=[("created_at", -1)],
    )
    if not tm_doc:
        raise HTTPException(status_code=404, detail="Threat model not generated for this scan yet")

    tm_id = str(tm_doc.pop("_id"))
    paths_cursor = db.attack_paths.find(
        {"threat_model_id": tm_id, "user_id": current_user["id"]}
    )
    attack_paths = []
    async for ap in paths_cursor:
        ap["id"] = str(ap.pop("_id"))
        attack_paths.append(ap)

    tm_doc["id"] = tm_id
    tm_doc["attack_paths"] = attack_paths
    return tm_doc
