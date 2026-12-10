from datetime import datetime, timezone
from typing import List, Optional
from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.database import get_database
from app.core.rate_limit import check_rate_limit
from app.core.security import get_current_user
from app.api.scans import _run_hybrid_pipeline
from app.schemas.models import (
    AutoFixDecisionRequest,
    AutoFixGenerateRequest,
    ContractVersionResponse,
    RemediationPatchResponse,
)
from app.services.autofix_service import generate_autofix_patch
from app.services.version_service import normalize_contract_family

router = APIRouter(prefix="/api/autofix", tags=["AI AutoFix"])


def _serialize_patch(doc: dict) -> dict:
    doc["id"] = str(doc.pop("_id"))
    return doc


@router.post("/generate", response_model=RemediationPatchResponse)
async def generate_patch(
    payload: AutoFixGenerateRequest,
    current_user: dict = Depends(get_current_user),
):
    check_rate_limit(current_user["id"])
    if not ObjectId.is_valid(payload.scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")

    db = get_database()
    scan = await db.scans.find_one({"_id": ObjectId(payload.scan_id), "user_id": current_user["id"]})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    finding = next((f for f in scan.get("findings", []) if f.get("id") == payload.finding_id), None)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found in this scan")

    generated = await generate_autofix_patch(scan, finding)

    patch_doc = {
        "user_id": current_user["id"],
        "scan_id": payload.scan_id,
        "filename": scan["filename"],
        "finding_id": finding["id"],
        "finding_detector": finding["detector"],
        "finding_title": finding["title"],
        "finding_severity": finding["vulnora_severity"],
        "finding_source": finding.get("source", "analyzer_reported"),
        "finding_line_start": finding.get("line_start", 1),
        "finding_line_end": finding.get("line_end", 1),
        "decision_status": "pending",
        "new_version_id": None,
        "new_scan_id": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "decided_at": None,
        **generated,
    }

    res = await db.remediation_patches.insert_one(patch_doc)
    patch_doc["id"] = str(res.inserted_id)
    patch_doc.pop("_id", None)
    return patch_doc


@router.post("/{patch_id}/decision", response_model=RemediationPatchResponse)
async def decide_patch(
    patch_id: str,
    payload: AutoFixDecisionRequest,
    current_user: dict = Depends(get_current_user),
):
    if not ObjectId.is_valid(patch_id):
        raise HTTPException(status_code=400, detail="Invalid patch ID")

    db = get_database()
    patch = await db.remediation_patches.find_one(
        {"_id": ObjectId(patch_id), "user_id": current_user["id"]}
    )
    if not patch:
        raise HTTPException(status_code=404, detail="Remediation patch not found")

    if patch.get("decision_status") != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Patch has already been {patch.get('decision_status')}.",
        )

    now = datetime.now(timezone.utc).isoformat()
    if payload.decision == "rejected":
        await db.remediation_patches.update_one(
            {"_id": ObjectId(patch_id)},
            {"$set": {"decision_status": "rejected", "decided_at": now}},
        )
        patch["decision_status"] = "rejected"
        patch["decided_at"] = now
        return _serialize_patch(patch)

    # Accept patch: preserve original scan untouched and create a new contract version + scan
    if patch.get("compiler_validation", {}).get("status") == "compile_failed":
        raise HTTPException(
            status_code=400,
            detail="Cannot accept a patch that failed Solidity compilation validation.",
        )

    family = normalize_contract_family(patch["filename"])
    latest_ver = await db.contract_versions.find_one(
        {"user_id": current_user["id"], "contract_family": family},
        sort=[("version_number", -1)],
    )
    next_num = (latest_ver["version_number"] + 1) if latest_ver else 2
    stem = family.rsplit(".", 1)[0]
    new_filename = f"{stem}_v{next_num}.sol"

    new_scan = await _run_hybrid_pipeline(
        filename=new_filename,
        source_code=patch["patched_code"],
        user_id=current_user["id"],
        parent_scan_id=patch["scan_id"],
        contract_family=family,
        patch_id=patch_id,
    )

    update_fields = {
        "decision_status": "accepted",
        "decided_at": now,
        "new_scan_id": new_scan["id"],
        "new_version_id": new_scan.get("version_id"),
    }
    await db.remediation_patches.update_one(
        {"_id": ObjectId(patch_id)},
        {"$set": update_fields},
    )
    patch.update(update_fields)
    return _serialize_patch(patch)


@router.get("/history", response_model=List[RemediationPatchResponse])
async def get_remediation_history(
    scan_id: Optional[str] = Query(default=None),
    decision_status: Optional[str] = Query(default=None, pattern="^(pending|accepted|rejected)$"),
    current_user: dict = Depends(get_current_user),
):
    db = get_database()
    query: dict = {"user_id": current_user["id"]}
    if scan_id:
        if not ObjectId.is_valid(scan_id):
            raise HTTPException(status_code=400, detail="Invalid scan ID")
        query["scan_id"] = scan_id
    if decision_status:
        query["decision_status"] = decision_status

    cursor = db.remediation_patches.find(query).sort("created_at", -1)
    return [_serialize_patch(doc) async for doc in cursor]


@router.get("/versions", response_model=List[ContractVersionResponse])
async def list_contract_versions(
    contract_family: Optional[str] = Query(default=None),
    current_user: dict = Depends(get_current_user),
):
    db = get_database()
    query: dict = {"user_id": current_user["id"]}
    if contract_family:
        query["contract_family"] = contract_family

    cursor = db.contract_versions.find(query).sort([("created_at", -1), ("version_number", -1)])
    versions = []
    async for doc in cursor:
        doc["id"] = str(doc.pop("_id"))
        doc.pop("source_code", None)
        versions.append(doc)
    return versions
