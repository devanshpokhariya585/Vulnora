from datetime import datetime, timezone
import re
from typing import List
from bson import ObjectId
from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, Query
from fastapi.responses import PlainTextResponse, HTMLResponse
from app.core.database import get_database
from app.core.security import get_current_user
from app.core.rate_limit import check_rate_limit
from app.analyzers.slither_runner import run_slither_analysis
from app.ai_client.inference_client import enrich_with_ai, answer_security_question
from app.scoring.risk_engine import deduplicate_findings, calculate_risk_score
from app.reports.report_generator import generate_markdown_report, generate_html_report
from app.services.version_service import create_contract_version, normalize_contract_family
from app.schemas.models import (
    ScanDetail,
    ScanSummary,
    PasteScanRequest,
    CompareRequest,
    AiAskRequest,
    FindingReviewRequest,
)

router = APIRouter(prefix="/api/scans", tags=["Scans"])

MAX_FILE_SIZE = 500 * 1024  # 500 KB


def _sanitize_sol_filename(raw_name: str) -> str:
    base = raw_name.split("/")[-1].split("\\")[-1].strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if not cleaned or cleaned in (".", ".."):
        cleaned = "Contract.sol"
    if not cleaned.endswith(".sol"):
        cleaned = f"{cleaned}.sol"
    return cleaned[:120]

async def _run_hybrid_pipeline(
    filename: str,
    source_code: str,
    user_id: str,
    parent_scan_id: str | None = None,
    contract_family: str | None = None,
    patch_id: str | None = None,
) -> dict:
    slither_findings, engine = run_slither_analysis(source_code)
    combined_findings, ai_summary, ai_model = await enrich_with_ai(source_code, slither_findings)
    final_findings = deduplicate_findings(combined_findings)
    risk_score, risk_grade, severity_counts = calculate_risk_score(final_findings)
    family = contract_family or normalize_contract_family(filename)

    db = get_database()
    latest_version = await db.contract_versions.find_one(
        {"user_id": user_id, "contract_family": family},
        sort=[("version_number", -1)],
    )
    next_ver = (latest_version["version_number"] + 1) if latest_version else 1

    doc = {
        "user_id": user_id,
        "filename": filename,
        "contract_family": family,
        "version_number": next_ver,
        "parent_scan_id": parent_scan_id,
        "source_code": source_code,
        "engine": engine,
        "ai_model": ai_model,
        "ai_executive_summary": ai_summary,
        "risk_score": risk_score,
        "risk_grade": risk_grade,
        "total_findings": len(final_findings),
        "severity_counts": severity_counts,
        "findings": final_findings,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    result = await db.scans.insert_one(doc)
    scan_id = str(result.inserted_id)

    version_doc = await create_contract_version(
        db,
        user_id=user_id,
        filename=filename,
        source_code=source_code,
        scan_id=scan_id,
        risk_score=risk_score,
        risk_grade=risk_grade,
        total_findings=len(final_findings),
        patch_id=patch_id,
        contract_family=family,
    )
    doc["id"] = scan_id
    doc["version_id"] = version_doc["id"]
    doc.pop("_id", None)
    return doc

@router.post("/upload", response_model=ScanDetail)
async def upload_contract(
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
):
    check_rate_limit(current_user["id"])
    if not file.filename or not file.filename.endswith(".sol"):
        raise HTTPException(status_code=400, detail="Only Solidity (.sol) files are allowed.")

    content_bytes = await file.read()
    if len(content_bytes) > MAX_FILE_SIZE:
        raise HTTPException(status_code=400, detail="File exceeds the 500 KB limit.")

    try:
        source_code = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Uploaded file must be valid UTF-8 Solidity code.")

    safe_filename = _sanitize_sol_filename(file.filename)
    return await _run_hybrid_pipeline(safe_filename, source_code, current_user["id"])

@router.post("/paste", response_model=ScanDetail)
async def scan_pasted_code(
    payload: PasteScanRequest,
    current_user: dict = Depends(get_current_user),
):
    check_rate_limit(current_user["id"])
    filename = _sanitize_sol_filename(payload.filename)
    return await _run_hybrid_pipeline(filename, payload.source_code, current_user["id"])

@router.post("/compare")
async def compare_versions(
    payload: CompareRequest,
    current_user: dict = Depends(get_current_user),
):
    check_rate_limit(current_user["id"])
    base_findings, base_engine = run_slither_analysis(payload.base_code)
    target_findings, target_engine = run_slither_analysis(payload.target_code)

    base_score, base_grade, _ = calculate_risk_score(base_findings)
    target_score, target_grade, _ = calculate_risk_score(target_findings)

    base_detectors = {f["detector"] for f in base_findings}
    target_detectors = {f["detector"] for f in target_findings}

    resolved = [f for f in base_findings if f["detector"] not in target_detectors]
    newly_introduced = [f for f in target_findings if f["detector"] not in base_detectors]
    persisting = [f for f in target_findings if f["detector"] in base_detectors]

    return {
        "base": {"filename": payload.base_filename, "risk_score": base_score, "risk_grade": base_grade, "count": len(base_findings)},
        "target": {"filename": payload.target_filename, "risk_score": target_score, "risk_grade": target_grade, "count": len(target_findings)},
        "score_delta": target_score - base_score,
        "resolved_findings": resolved,
        "newly_introduced_findings": newly_introduced,
        "persisting_findings": persisting,
    }

@router.post("/ask-ai")
async def ask_vulnora_ai(
    payload: AiAskRequest,
    current_user: dict = Depends(get_current_user),
):
    check_rate_limit(f"ask:{current_user['id']}", limit=30, window_seconds=60)
    if not ObjectId.is_valid(payload.scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    db = get_database()
    doc = await db.scans.find_one({"_id": ObjectId(payload.scan_id), "user_id": current_user["id"]})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    answer = await answer_security_question(doc, payload.question)
    return {"answer": answer, "ai_model": doc.get("ai_model", "vulnora-ai")}

@router.patch("/{scan_id}/findings/{finding_id}")
async def update_finding_review(
    scan_id: str,
    finding_id: str,
    payload: FindingReviewRequest,
    current_user: dict = Depends(get_current_user),
):
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    db = get_database()
    doc = await db.scans.find_one({"_id": ObjectId(scan_id), "user_id": current_user["id"]})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")

    updated = False
    for f in doc["findings"]:
        if f["id"] == finding_id:
            f["review_status"] = payload.status
            updated = True
            break

    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")

    risk_score, risk_grade, severity_counts = calculate_risk_score(doc["findings"])
    await db.scans.update_one(
        {"_id": ObjectId(scan_id)},
        {"$set": {
            "findings": doc["findings"],
            "risk_score": risk_score,
            "risk_grade": risk_grade,
            "severity_counts": severity_counts,
        }},
    )
    return {"risk_score": risk_score, "risk_grade": risk_grade, "findings": doc["findings"]}

@router.get("", response_model=List[ScanSummary])
async def list_scans(current_user: dict = Depends(get_current_user)):
    db = get_database()
    cursor = db.scans.find({"user_id": current_user["id"]}).sort("created_at", -1)
    scans = []
    async for doc in cursor:
        scans.append({
            "id": str(doc["_id"]),
            "filename": doc["filename"],
            "engine": doc["engine"],
            "ai_model": doc.get("ai_model", "vulnora-ai"),
            "risk_score": doc["risk_score"],
            "risk_grade": doc["risk_grade"],
            "total_findings": doc["total_findings"],
            "severity_counts": doc["severity_counts"],
            "created_at": doc["created_at"],
        })
    return scans

@router.get("/{scan_id}", response_model=ScanDetail)
async def get_scan(scan_id: str, current_user: dict = Depends(get_current_user)):
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    db = get_database()
    doc = await db.scans.find_one({"_id": ObjectId(scan_id), "user_id": current_user["id"]})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    doc["id"] = str(doc.pop("_id"))
    return doc

@router.delete("/{scan_id}")
async def delete_scan(scan_id: str, current_user: dict = Depends(get_current_user)):
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    db = get_database()
    res = await db.scans.delete_one({"_id": ObjectId(scan_id), "user_id": current_user["id"]})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Scan not found")
    await db.threat_models.delete_many({"scan_id": scan_id, "user_id": current_user["id"]})
    await db.attack_paths.delete_many({"scan_id": scan_id, "user_id": current_user["id"]})
    return {"message": "Scan deleted successfully"}

@router.get("/{scan_id}/report")
async def download_report(
    scan_id: str,
    format: str = Query("md", pattern="^(md|html)$"),
    current_user: dict = Depends(get_current_user),
):
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    db = get_database()
    doc = await db.scans.find_one({"_id": ObjectId(scan_id), "user_id": current_user["id"]})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    doc["id"] = str(doc.pop("_id"))
    base_name = _sanitize_sol_filename(doc["filename"]).replace(".sol", "")
    if format == "html":
        return HTMLResponse(
            content=generate_html_report(doc),
            headers={
                "Content-Disposition": f'attachment; filename="{base_name}_vulnora_report.html"',
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline';",
            },
        )
    return PlainTextResponse(
        content=generate_markdown_report(doc),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{base_name}_vulnora_report.md"'},
    )
