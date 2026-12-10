import math
from typing import List, Dict, Tuple

SEVERITY_WEIGHTS = {
    "Critical": 25.0,
    "High": 18.0,
    "Medium": 10.0,
    "Low": 4.0,
    "Informational": 1.0,
}

CONFIDENCE_MULTIPLIERS = {
    "High": 1.0,
    "Medium": 0.75,
    "Low": 0.45,
}

SOURCE_MULTIPLIERS = {
    "analyzer_reported": 1.0,
    "hybrid": 1.0,
    "verified": 1.0,
    "ai_observation": 0.5,  # Unverified AI-only observations carry half weight
}

SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}

def deduplicate_findings(findings: List[dict]) -> List[dict]:
    seen = {}
    for f in findings:
        key = (f["detector"], f["line_start"])
        if key not in seen:
            seen[key] = f
        else:
            # Prefer analyzer_reported/hybrid over ai_observation
            if seen[key]["source"] == "ai_observation" and f["source"] != "ai_observation":
                seen[key] = f

    unique = list(seen.values())
    unique.sort(key=lambda x: (SEVERITY_ORDER.get(x["vulnora_severity"], 99), x["line_start"]))
    return unique

def calculate_risk_score(findings: List[dict]) -> Tuple[int, str, Dict[str, int]]:
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    raw_sum = 0.0

    for f in findings:
        if f.get("review_status") == "false_positive":
            continue
        sev = f.get("vulnora_severity", "Medium")
        conf = f.get("confidence", "Medium")
        src = f.get("source", "analyzer_reported")
        if sev in counts:
            counts[sev] += 1
        weight = SEVERITY_WEIGHTS.get(sev, 5.0)
        c_mult = CONFIDENCE_MULTIPLIERS.get(conf, 0.75)
        s_mult = SOURCE_MULTIPLIERS.get(src, 1.0)
        raw_sum += weight * c_mult * s_mult

    if raw_sum <= 0:
        score = 0
    else:
        score = round(100 * (1 - math.exp(-raw_sum / 50.0)))
        score = max(1, min(100, score))

    if score >= 80:
        grade = "Critical Risk"
    elif score >= 55:
        grade = "High Risk"
    elif score >= 30:
        grade = "Medium Risk"
    elif score >= 1:
        grade = "Low Risk"
    else:
        grade = "Clean"

    return score, grade, counts
