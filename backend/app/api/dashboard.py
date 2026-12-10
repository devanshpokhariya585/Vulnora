import re
from typing import Optional
from fastapi import APIRouter, Depends, Query
from app.core.database import get_database
from app.core.security import get_current_user
from app.services.version_service import normalize_contract_family

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard & Analytics"])

SEVERITY_KEYS = ["Critical", "High", "Medium", "Low", "Informational"]


@router.get("/stats")
async def get_dashboard_stats(current_user: dict = Depends(get_current_user)):
    db = get_database()
    cursor = db.scans.find({"user_id": current_user["id"]}).sort("created_at", -1)
    scans = [doc async for doc in cursor]

    total_scans = len(scans)
    avg_risk = round(sum(s["risk_score"] for s in scans) / total_scans) if total_scans else 0
    severity_totals = {k: 0 for k in SEVERITY_KEYS}

    for s in scans:
        for k, v in s.get("severity_counts", {}).items():
            if k in severity_totals:
                severity_totals[k] += v

    recent = [
        {
            "id": str(s["_id"]),
            "filename": s["filename"],
            "risk_score": s["risk_score"],
            "risk_grade": s["risk_grade"],
            "total_findings": s["total_findings"],
            "created_at": s["created_at"],
        }
        for s in scans[:8]
    ]

    return {
        "total_scans": total_scans,
        "average_risk_score": avg_risk,
        "total_vulnerabilities": sum(severity_totals.values()),
        "critical_count": severity_totals["Critical"],
        "severity_breakdown": [{"name": k, "count": v} for k, v in severity_totals.items()],
        "recent_scans": recent,
    }


@router.get("/analytics")
async def get_advanced_analytics(
    start_date: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    end_date: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    severity: Optional[str] = Query(default=None, pattern=r"^(Critical|High|Medium|Low|Informational)$"),
    contract: Optional[str] = Query(default=None, max_length=120),
    category: Optional[str] = Query(default=None, max_length=80),
    current_user: dict = Depends(get_current_user),
):
    db = get_database()
    user_id = current_user["id"]

    # 1. Fetch distinct available filter values from all user's scans
    filter_meta_pipeline = [
        {"$match": {"user_id": user_id}},
        {"$project": {"filename": 1, "findings.detector": 1}},
    ]
    all_contracts_set = set()
    all_categories_set = set()
    async for doc in db.scans.aggregate(filter_meta_pipeline):
        if doc.get("filename"):
            all_contracts_set.add(normalize_contract_family(doc["filename"]))
        for f in doc.get("findings", []):
            if f.get("detector"):
                all_categories_set.add(f["detector"])

    # 2. Build MongoDB match stage for scans
    scan_match: dict = {"user_id": user_id}
    if start_date or end_date:
        date_cond: dict = {}
        if start_date:
            date_cond["$gte"] = f"{start_date}T00:00:00"
        if end_date:
            date_cond["$lte"] = f"{end_date}T23:59:59.999999"
        scan_match["created_at"] = date_cond

    if contract:
        stem = re.escape(contract.rsplit(".", 1)[0])
        scan_match["$or"] = [
            {"contract_family": contract},
            {"filename": contract},
            {"filename": {"$regex": f"^{stem}(_v\\d+)?\\.sol$", "$options": "i"}},
        ]

    # 3. Scan-level aggregation (chronological scans)
    scans_cursor = db.scans.find(scan_match).sort("created_at", 1)
    scans = [doc async for doc in scans_cursor]

    # Precompute accepted/resolved finding keys from remediation_patches
    patch_match: dict = {"user_id": user_id}
    if start_date or end_date:
        patch_match["created_at"] = scan_match["created_at"]

    patch_stats_pipeline = [
        {"$match": patch_match},
        {
            "$group": {
                "_id": None,
                "total_patches": {"$sum": 1},
                "accepted": {"$sum": {"$cond": [{"$eq": ["$decision_status", "accepted"]}, 1, 0]}},
                "rejected": {"$sum": {"$cond": [{"$eq": ["$decision_status", "rejected"]}, 1, 0]}},
                "pending": {"$sum": {"$cond": [{"$eq": ["$decision_status", "pending"]}, 1, 0]}},
                "resolved": {
                    "$sum": {
                        "$cond": [
                            {"$eq": ["$post_patch_analysis.original_finding_status", "resolved"]},
                            1,
                            0,
                        ]
                    }
                },
                "partially_resolved": {
                    "$sum": {
                        "$cond": [
                            {"$eq": ["$post_patch_analysis.original_finding_status", "partially_resolved"]},
                            1,
                            0,
                        ]
                    }
                },
                "unresolved": {
                    "$sum": {
                        "$cond": [
                            {"$eq": ["$post_patch_analysis.original_finding_status", "unresolved"]},
                            1,
                            0,
                        ]
                    }
                },
                "validation_failed": {
                    "$sum": {
                        "$cond": [
                            {"$eq": ["$post_patch_analysis.original_finding_status", "validation_failed"]},
                            1,
                            0,
                        ]
                    }
                },
            }
        },
    ]
    patch_agg_docs = [doc async for doc in db.remediation_patches.aggregate(patch_stats_pipeline)]
    raw_patch_stats = patch_agg_docs[0] if patch_agg_docs else {}
    total_patches = raw_patch_stats.get("total_patches", 0)
    accepted_patches = raw_patch_stats.get("accepted", 0)
    resolved_patches = raw_patch_stats.get("resolved", 0)

    remediated_finding_pairs = set()
    accepted_patch_count_by_family: dict[str, int] = {}
    async for p in db.remediation_patches.find({"user_id": user_id, "decision_status": "accepted"}):
        fam = normalize_contract_family(p.get("filename", ""))
        accepted_patch_count_by_family[fam] = accepted_patch_count_by_family.get(fam, 0) + 1
        if p.get("post_patch_analysis", {}).get("original_finding_status") == "resolved":
            remediated_finding_pairs.add((p.get("scan_id"), p.get("finding_id")))

    # 4. Aggregate findings via MongoDB unwind pipeline when possible, and compute filtered views
    finding_match: dict = {}
    if severity:
        finding_match["findings.vulnora_severity"] = severity
    if category:
        finding_match["findings.detector"] = category

    category_pipeline = [{"$match": scan_match}, {"$unwind": "$findings"}]
    if finding_match:
        category_pipeline.append({"$match": finding_match})
    category_pipeline.extend([
        {
            "$group": {
                "_id": "$findings.detector",
                "title": {"$first": "$findings.title"},
                "severity": {"$first": "$findings.vulnora_severity"},
                "count": {"$sum": 1},
                "sample_scan_id": {"$last": {"$toString": "$_id"}},
                "sample_finding_id": {"$last": "$findings.id"},
                "sample_filename": {"$last": "$filename"},
            }
        },
        {"$sort": {"count": -1}},
    ])
    category_rows = [
        {
            "category": doc["_id"],
            "title": doc["title"],
            "severity": doc["severity"],
            "count": doc["count"],
            "sample_scan_id": doc["sample_scan_id"],
            "sample_finding_id": doc["sample_finding_id"],
            "sample_filename": doc["sample_filename"],
        }
        async for doc in db.scans.aggregate(category_pipeline)
    ]

    # Activity by date via MongoDB aggregation
    activity_pipeline = [
        {"$match": scan_match},
        {
            "$group": {
                "_id": {"$substrCP": ["$created_at", 0, 10]},
                "scans": {"$sum": 1},
                "findings": {"$sum": "$total_findings"},
                "avg_risk": {"$avg": "$risk_score"},
            }
        },
        {"$sort": {"_id": 1}},
    ]
    scan_activity_trends = [
        {
            "date": doc["_id"],
            "scans": doc["scans"],
            "findings": doc["findings"],
            "avg_risk": round(doc["avg_risk"] or 0),
        }
        async for doc in db.scans.aggregate(activity_pipeline)
    ]

    # Compute exact filtered finding-level & contract-level analytics from scans
    severity_totals = {k: 0 for k in SEVERITY_KEYS}
    review_counts = {
        "analyzer_reported": 0,
        "ai_observation": 0,
        "verified": 0,
        "human_reviewed": 0,
        "false_positive": 0,
    }
    source_counts = {"analyzer_reported": 0, "ai_observation": 0, "hybrid": 0}
    fixed_count = 0
    unresolved_count = 0
    total_filtered_findings = 0

    contract_groups: dict[str, dict] = {}
    risk_score_trends = []
    recent_scans = []
    filtered_scan_count = 0
    risk_sum = 0

    for s in scans:
        scan_id = str(s["_id"])
        fam = s.get("contract_family") or normalize_contract_family(s["filename"])
        matching_findings = []
        for f in s.get("findings", []):
            if severity and f.get("vulnora_severity") != severity:
                continue
            if category and f.get("detector") != category:
                continue
            matching_findings.append(f)

        # If severity/category filter is active, only include scans that have matching findings
        if (severity or category) and not matching_findings:
            continue

        filtered_scan_count += 1
        risk_sum += s.get("risk_score", 0)

        risk_score_trends.append({
            "scan_id": scan_id,
            "label": f"{s['filename']} ({s['created_at'][:10]})",
            "date": s["created_at"][:10],
            "filename": s["filename"],
            "risk_score": s.get("risk_score", 0),
            "risk_grade": s.get("risk_grade", "Clean"),
            "findings": len(matching_findings),
        })

        for f in matching_findings:
            total_filtered_findings += 1
            sev = f.get("vulnora_severity", "Medium")
            if sev in severity_totals:
                severity_totals[sev] += 1

            r_stat = f.get("review_status", "analyzer_reported")
            if r_stat in review_counts:
                review_counts[r_stat] += 1

            src = f.get("source", "analyzer_reported")
            if src in source_counts:
                source_counts[src] += 1

            if r_stat == "false_positive":
                continue
            elif (scan_id, f.get("id")) in remediated_finding_pairs:
                fixed_count += 1
            else:
                unresolved_count += 1

        if fam not in contract_groups:
            contract_groups[fam] = {
                "contract_family": fam,
                "scan_count": 0,
                "first_risk_score": s.get("risk_score", 0),
                "latest_risk_score": s.get("risk_score", 0),
                "latest_risk_grade": s.get("risk_grade", "Clean"),
                "latest_scan_id": scan_id,
                "latest_filename": s["filename"],
                "latest_findings": len(matching_findings),
                "accepted_patches": accepted_patch_count_by_family.get(fam, 0),
                "last_scanned_at": s["created_at"],
            }
        grp = contract_groups[fam]
        grp["scan_count"] += 1
        grp["latest_risk_score"] = s.get("risk_score", 0)
        grp["latest_risk_grade"] = s.get("risk_grade", "Clean")
        grp["latest_scan_id"] = scan_id
        grp["latest_filename"] = s["filename"]
        grp["latest_findings"] = len(matching_findings)
        grp["last_scanned_at"] = s["created_at"]

        recent_scans.append({
            "id": scan_id,
            "filename": s["filename"],
            "risk_score": s.get("risk_score", 0),
            "risk_grade": s.get("risk_grade", "Clean"),
            "total_findings": len(matching_findings),
            "created_at": s["created_at"],
            "version_number": s.get("version_number", 1),
        })

    contract_comparison = []
    for grp in contract_groups.values():
        grp["risk_delta"] = grp["latest_risk_score"] - grp["first_risk_score"]
        contract_comparison.append(grp)
    contract_comparison.sort(key=lambda x: x["last_scanned_at"], reverse=True)
    recent_scans.reverse()

    acceptance_rate = round((accepted_patches / total_patches) * 100) if total_patches else 0
    resolution_rate = round((resolved_patches / total_patches) * 100) if total_patches else 0

    return {
        "summary": {
            "total_contracts_analyzed": len(contract_groups),
            "total_scans": filtered_scan_count,
            "total_vulnerabilities": total_filtered_findings,
            "average_risk_score": round(risk_sum / filtered_scan_count) if filtered_scan_count else 0,
            "critical_count": severity_totals["Critical"],
            "fixed_findings": fixed_count,
            "unresolved_findings": unresolved_count,
            "false_positives": review_counts["false_positive"],
            "human_reviewed": review_counts["human_reviewed"] + review_counts["verified"],
        },
        "severity_breakdown": [{"name": k, "count": v} for k, v in severity_totals.items()],
        "fixed_vs_unresolved": [
            {"name": "Fixed (AutoFix Verified)", "count": fixed_count},
            {"name": "Unresolved", "count": unresolved_count},
            {"name": "False Positive", "count": review_counts["false_positive"]},
        ],
        "review_status_breakdown": [
            {"name": k, "count": v} for k, v in review_counts.items()
        ],
        "source_breakdown": [
            {"name": "Analyzer Reported", "key": "analyzer_reported", "count": source_counts["analyzer_reported"]},
            {"name": "AI Observation", "key": "ai_observation", "count": source_counts["ai_observation"]},
            {"name": "Hybrid", "key": "hybrid", "count": source_counts["hybrid"]},
        ],
        "category_distribution": category_rows,
        "top_vulnerability_types": category_rows[:6],
        "risk_score_trends": risk_score_trends,
        "contract_comparison": contract_comparison,
        "scan_activity_trends": scan_activity_trends,
        "remediation_stats": {
            "total_patches": total_patches,
            "accepted": accepted_patches,
            "rejected": raw_patch_stats.get("rejected", 0),
            "pending": raw_patch_stats.get("pending", 0),
            "resolved": resolved_patches,
            "partially_resolved": raw_patch_stats.get("partially_resolved", 0),
            "unresolved": raw_patch_stats.get("unresolved", 0),
            "validation_failed": raw_patch_stats.get("validation_failed", 0),
            "acceptance_rate": acceptance_rate,
            "resolution_rate": resolution_rate,
        },
        "recent_scans": recent_scans[:8],
        "available_filters": {
            "contracts": sorted(all_contracts_set),
            "categories": sorted(all_categories_set),
            "severities": SEVERITY_KEYS,
        },
    }
