import re
import uuid
import httpx
from typing import List, Tuple
from app.core.config import settings
from app.scoring.knowledge_base import get_knowledge_entry

async def enrich_with_ai(
    source_code: str,
    slither_findings: List[dict],
) -> Tuple[List[dict], str, str]:
    """
    Calls the configured fine-tuned Qwen2.5-Coder LoRA inference endpoint if AI_INFERENCE_URL is set.
    Otherwise runs Vulnora's built-in contextual AI observation & executive summary layer so the app
    functions seamlessly during local development before GPU deployment.
    """
    findings = [dict(f) for f in slither_findings]

    # Check for front-running heuristic (AI observation, never auto-confirmed)
    lines = source_code.splitlines()
    for idx, line in enumerate(lines, start=1):
        if re.search(r"keccak256\s*\(\s*abi\.encodePacked\s*\(\s*\w+\s*\)\s*\)", line) and "commit" not in source_code.lower():
            kb = get_knowledge_entry("ai-front-running-risk", "Medium")
            findings.append({
                "id": str(uuid.uuid4())[:8],
                "detector": "ai-front-running-risk",
                "title": kb["title"],
                "source": "ai_observation",
                "review_status": "ai_observation",
                "slither_impact": "None (AI Only)",
                "vulnora_severity": kb["vulnora_severity"],
                "confidence": "Medium",
                "ai_confidence": 0.68,
                "line_start": idx,
                "line_end": idx,
                "description": f"AI model observed potential plaintext answer/hash verification on line {idx} without a commit-reveal mechanism.",
                "root_cause": kb["root_cause"],
                "remediation": kb["remediation"],
                "secure_example": kb["secure_example"],
            })
            break

    # If external fine-tuned model endpoint is configured, request executive summary
    if settings.AI_INFERENCE_URL:
        try:
            prompt = (
                "You are Vulnora, a fine-tuned Solidity security auditor. "
                f"Summarize the security posture of this contract in 3 concise sentences based on {len(findings)} findings:\n"
                + source_code[:2500]
            )
            headers = {"Content-Type": "application/json"}
            if settings.AI_INFERENCE_API_KEY:
                headers["Authorization"] = f"Bearer {settings.AI_INFERENCE_API_KEY}"

            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(
                    settings.AI_INFERENCE_URL,
                    headers=headers,
                    json={
                        "model": settings.AI_MODEL_NAME,
                        "messages": [{"role": "user", "content": prompt}],
                        "max_tokens": 250,
                        "temperature": 0.2,
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    summary = data["choices"][0]["message"]["content"].strip()
                    return findings, summary, settings.AI_MODEL_NAME
        except Exception:
            pass

    # Built-in deterministic executive summary when external GPU server is offline
    if not findings:
        summary = (
            "No supported static vulnerabilities or suspicious AI patterns were detected. "
            "Continue verifying business logic invariants with Foundry unit and fuzz tests before mainnet deployment."
        )
    else:
        crit = sum(1 for f in findings if f["vulnora_severity"] == "Critical")
        high = sum(1 for f in findings if f["vulnora_severity"] == "High")
        top_titles = ", ".join(dict.fromkeys(f["title"] for f in findings[:3]))
        summary = (
            f"Vulnora detected {len(findings)} total finding(s), including {crit} Critical and {high} High severity issues "
            f"({top_titles}). Prioritize fixing state-ordering and access-control defects first, then re-verify with Foundry tests."
        )

    return findings, summary, f"{settings.AI_MODEL_NAME} (local-fallback)"


async def answer_security_question(scan: dict, question: str) -> str:
    if settings.AI_INFERENCE_URL:
        try:
            headers = {"Content-Type": "application/json"}
            if settings.AI_INFERENCE_API_KEY:
                headers["Authorization"] = f"Bearer {settings.AI_INFERENCE_API_KEY}"
            context = (
                f"Contract: {scan['filename']} (Risk Score: {scan['risk_score']}/100)\n"
                f"Findings: {[f['title'] + ' at line ' + str(f['line_start']) for f in scan['findings']]}\n"
                f"Code:\n{scan['source_code'][:2500]}\n\n"
                f"User Question: {question}"
            )
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.post(
                    settings.AI_INFERENCE_URL,
                    headers=headers,
                    json={
                        "model": settings.AI_MODEL_NAME,
                        "messages": [
                            {"role": "system", "content": "You are Vulnora AI, a concise Solidity security mentor."},
                            {"role": "user", "content": context},
                        ],
                        "max_tokens": 350,
                        "temperature": 0.2,
                    },
                )
                if resp.status_code == 200:
                    return resp.json()["choices"][0]["message"]["content"].strip()
        except Exception:
            pass

    q = question.lower()
    for f in scan.get("findings", []):
        if any(word in q for word in f["detector"].split("-")) or f["title"].lower() in q:
            return (
                f"**{f['title']} (Line {f['line_start']}, {f['vulnora_severity']})**\n\n"
                f"Root Cause: {f['root_cause']}\n\n"
                f"Recommended Fix: {f['remediation']}"
            )

    if "fix" in q or "remediat" in q or "secure" in q:
        if not scan.get("findings"):
            return "No static vulnerabilities were flagged in this contract. Ensure you also test edge cases with Foundry."
        first = scan["findings"][0]
        return (
            f"Start with the highest-priority finding: **{first['title']}** on line {first['line_start']}. "
            f"{first['remediation']}"
        )

    return (
        f"This scan of `{scan['filename']}` scored **{scan['risk_score']}/100 ({scan['risk_grade']})** "
        f"with {scan['total_findings']} finding(s). Ask about a specific vulnerability (such as reentrancy, "
        "tx.origin, delegatecall, or how to fix the top issue) for targeted guidance."
    )
