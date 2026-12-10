import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from typing import Tuple, List
from app.scoring.knowledge_base import get_knowledge_entry
from app.scoring.risk_engine import deduplicate_findings
from app.analyzers.compiler import _find_working_solc

def _run_static_fallback(source_code: str) -> List[dict]:
    lines = source_code.splitlines()
    raw = []

    def add(detector: str, slither_impact: str, confidence: str, line_no: int, desc: str):
        kb = get_knowledge_entry(detector, slither_impact)
        raw.append({
            "id": str(uuid.uuid4())[:8],
            "detector": detector,
            "title": kb["title"],
            "source": "analyzer_reported",
            "review_status": "analyzer_reported",
            "slither_impact": slither_impact,
            "vulnora_severity": kb["vulnora_severity"],
            "confidence": confidence,
            "ai_confidence": 0.90 if confidence == "High" else 0.75,
            "line_start": line_no,
            "line_end": line_no,
            "description": desc,
            "root_cause": kb["root_cause"],
            "remediation": kb["remediation"],
            "secure_example": kb["secure_example"],
        })

    in_loop = False
    brace_depth = 0
    loop_start_depth = 0

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue

        if re.search(r"\b(for|while)\s*\(", stripped):
            in_loop = True
            loop_start_depth = brace_depth

        brace_depth += stripped.count("{") - stripped.count("}")
        if in_loop and brace_depth <= loop_start_depth and "}" in stripped:
            in_loop = False

        if "tx.origin" in stripped:
            add("tx-origin", "Medium", "High", idx, f"Use of tx.origin detected on line {idx}.")
        if ".delegatecall(" in stripped:
            prev_context = "\n".join(lines[max(0, idx - 5):idx])
            is_trusted = (
                "trustedImplementation.delegatecall(" in stripped
                or ("trustedImplementation" in prev_context and "require(" in prev_context)
            )
            if not is_trusted:
                add("controlled-delegatecall", "High", "High", idx, f"Low-level delegatecall detected on line {idx}.")
        if "selfdestruct(" in stripped or "suicide(" in stripped:
            add("suicidal", "High", "High", idx, f"Unprotected selfdestruct call on line {idx}.")
        if "block.timestamp" in stripped and any(op in stripped for op in ["%", "==", "<", ">", "require", "if"]):
            add("timestamp", "Low", "Medium", idx, f"block.timestamp used in logic on line {idx}.")
        if ".call{value:" in stripped or ".call.value(" in stripped:
            lookahead = "\n".join(lines[idx:min(len(lines), idx + 6)])
            if re.search(r"balances\s*\[.*\]\s*=\s*0|\-=\s*", lookahead):
                add("reentrancy-eth", "High", "High", idx, f"External ETH transfer on line {idx} precedes state balance update.")
        if re.search(r"\.send\s*\(", stripped) and not re.search(r"(require|if|bool\s+\w+\s*=)", stripped):
            add("unchecked-send", "Medium", "High", idx, f"Unchecked .send() return value on line {idx}.")
        if in_loop and any(tok in stripped for tok in [".transfer(", ".send(", ".call{"]):
            add("calls-loop", "Low", "Medium", idx, f"External ETH transfer inside loop on line {idx}.")
        if stripped.startswith("pragma solidity") and any(v in stripped for v in ["0.4.", "0.5.", "0.6.", "0.7."]):
            add("solc-version", "Informational", "High", idx, f"Compiler pragma <0.8.0 on line {idx} lacks built-in overflow checks.")
        if re.search(r"function\s+(setOwner|changeOwner|transferOwnership)\s*\(", stripped):
            fn_body = "\n".join(lines[idx:min(len(lines), idx + 6)])
            if "address(0)" not in fn_body:
                add("missing-zero-check", "Low", "Medium", idx, f"Owner update function on line {idx} lacks a zero-address check.")

    return deduplicate_findings(raw)

def run_slither_analysis(source_code: str) -> Tuple[List[dict], str]:
    slither_bin = shutil.which("slither")
    solc_bin, _ = _find_working_solc()
    if not slither_bin or not solc_bin:
        return _run_static_fallback(source_code), "vulnora-static-fallback"

    temp_dir = tempfile.mkdtemp(prefix="vulnora_scan_")
    temp_file = os.path.join(temp_dir, f"{uuid.uuid4().hex}.sol")

    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            f.write(source_code)

        proc = subprocess.run(
            [slither_bin, temp_file, "--json", "-"],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if not proc.stdout.strip():
            return _run_static_fallback(source_code), "vulnora-static-fallback"

        data = json.loads(proc.stdout)
        if not data.get("success", False):
            return _run_static_fallback(source_code), "vulnora-static-fallback"

        detectors = data.get("results", {}).get("detectors", [])
        parsed = []
        for det in detectors:
            check = det.get("check", "unknown-detector")
            impact = det.get("impact", "Medium")
            confidence = det.get("confidence", "Medium")
            description = det.get("description", "").strip()

            line_start, line_end = 1, 1
            elements = det.get("elements", [])
            if elements:
                lines_list = elements[0].get("source_mapping", {}).get("lines", [])
                if lines_list:
                    line_start = min(lines_list)
                    line_end = max(lines_list)

            kb = get_knowledge_entry(check, impact)
            parsed.append({
                "id": str(uuid.uuid4())[:8],
                "detector": check,
                "title": kb["title"],
                "source": "analyzer_reported",
                "review_status": "analyzer_reported",
                "slither_impact": impact,
                "vulnora_severity": kb["vulnora_severity"],
                "confidence": confidence,
                "ai_confidence": 0.92 if confidence == "High" else 0.78,
                "line_start": line_start,
                "line_end": line_end,
                "description": description or kb["root_cause"],
                "root_cause": kb["root_cause"],
                "remediation": kb["remediation"],
                "secure_example": kb["secure_example"],
            })

        return deduplicate_findings(parsed), "slither"

    except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception):
        return _run_static_fallback(source_code), "vulnora-static-fallback"
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
