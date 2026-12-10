import re
from datetime import datetime, timezone


def normalize_contract_family(filename: str) -> str:
    """Derive a stable contract family name (e.g. `VulnerableVault_v2.sol` -> `VulnerableVault.sol`)."""
    stem = filename.rsplit(".", 1)[0]
    stem = re.sub(r"_v\d+$", "", stem, flags=re.IGNORECASE)
    return f"{stem}.sol"


async def create_contract_version(
    db,
    *,
    user_id: str,
    filename: str,
    source_code: str,
    scan_id: str,
    risk_score: int,
    risk_grade: str,
    total_findings: int,
    parent_version_id: str | None = None,
    patch_id: str | None = None,
    contract_family: str | None = None,
) -> dict:
    """Persist a new immutable contract version record in `contract_versions`."""
    family = contract_family or normalize_contract_family(filename)
    latest = await db.contract_versions.find_one(
        {"user_id": user_id, "contract_family": family},
        sort=[("version_number", -1)],
    )
    next_version = (latest["version_number"] + 1) if latest else 1
    resolved_parent = parent_version_id or (str(latest["_id"]) if latest else None)

    version_doc = {
        "user_id": user_id,
        "contract_family": family,
        "version_number": next_version,
        "filename": filename,
        "source_code": source_code,
        "scan_id": scan_id,
        "patch_id": patch_id,
        "parent_version_id": resolved_parent,
        "risk_score": risk_score,
        "risk_grade": risk_grade,
        "total_findings": total_findings,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    res = await db.contract_versions.insert_one(version_doc)
    version_doc["id"] = str(res.inserted_id)
    version_doc.pop("_id", None)
    return version_doc
