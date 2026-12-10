import difflib
import json
import logging
import re
from typing import Optional
import httpx

from app.core.config import settings
from app.analyzers.compiler import validate_solidity_compilation
from app.analyzers.slither_runner import run_slither_analysis
from app.scoring.risk_engine import deduplicate_findings, calculate_risk_score

logger = logging.getLogger("vulnora.autofix")


def compute_line_diff(original_code: str, patched_code: str) -> tuple[list[dict], list[int]]:
    """
    Compute structured line-by-line diff records and the 1-based line numbers
    that were added or modified in `patched_code`.
    """
    orig_lines = original_code.splitlines()
    patch_lines = patched_code.splitlines()
    matcher = difflib.SequenceMatcher(None, orig_lines, patch_lines)

    diff_lines: list[dict] = []
    changed_lines: list[int] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                diff_lines.append({
                    "type": "context",
                    "original_line": i1 + offset + 1,
                    "patched_line": j1 + offset + 1,
                    "content": orig_lines[i1 + offset],
                })
        elif tag in ("replace", "delete"):
            for offset in range(i2 - i1):
                diff_lines.append({
                    "type": "removed",
                    "original_line": i1 + offset + 1,
                    "patched_line": None,
                    "content": orig_lines[i1 + offset],
                })
            if tag == "replace":
                for offset in range(j2 - j1):
                    p_ln = j1 + offset + 1
                    changed_lines.append(p_ln)
                    diff_lines.append({
                        "type": "added",
                        "original_line": None,
                        "patched_line": p_ln,
                        "content": patch_lines[j1 + offset],
                    })
        elif tag == "insert":
            for offset in range(j2 - j1):
                p_ln = j1 + offset + 1
                changed_lines.append(p_ln)
                diff_lines.append({
                    "type": "added",
                    "original_line": None,
                    "patched_line": p_ln,
                    "content": patch_lines[j1 + offset],
                })

    return diff_lines, changed_lines


def _find_enclosing_function_bounds(lines: list[str], target_line: int) -> tuple[int, int]:
    """Find 0-based (start_idx, end_idx) of the Solidity function enclosing 1-based target_line."""
    idx = max(0, min(len(lines) - 1, target_line - 1))
    start_idx = None
    for i in range(idx, -1, -1):
        if re.search(r"\bfunction\s+\w*\s*\(", lines[i]):
            start_idx = i
            break
    if start_idx is None:
        return max(0, idx - 5), min(len(lines) - 1, idx + 5)

    depth = 0
    seen_brace = False
    for j in range(start_idx, len(lines)):
        depth += lines[j].count("{") - lines[j].count("}")
        if "{" in lines[j]:
            seen_brace = True
        if seen_brace and depth <= 0:
            return start_idx, j
    return start_idx, len(lines) - 1


def _find_contract_open_line(lines: list[str], before_line: int) -> int | None:
    """Return 0-based index of the `contract ... {` opening line preceding `before_line`."""
    for i in range(min(len(lines) - 1, before_line), -1, -1):
        if re.search(r"\bcontract\s+\w+", lines[i]) and "{" in lines[i]:
            return i
    for i in range(len(lines)):
        if re.search(r"\bcontract\s+\w+", lines[i]) and "{" in lines[i]:
            return i
    return None


def _apply_deterministic_patch(source_code: str, finding: dict) -> tuple[str, str, str, float]:
    """
    Context-aware deterministic Solidity patcher used when external GPU inference
    is unavailable or returns invalid output.
    Returns (patched_code, root_cause_explanation, fix_explanation, confidence).
    """
    detector = finding.get("detector", "")
    line_start = int(finding.get("line_start", 1))
    lines = source_code.splitlines()
    root_cause = finding.get("root_cause", "Unsafe Solidity pattern detected.")

    # 1. Reentrancy (ETH drain or state manipulation)
    if detector in ("reentrancy-eth", "reentrancy-no-eth"):
        fn_start, fn_end = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)

        # Reorder post-call balance zeroing or decrement before the external call inside function
        call_idx = None
        effect_idx = None
        for k in range(fn_start, fn_end + 1):
            if call_idx is None and (".call{value:" in new_lines[k] or ".call.value(" in new_lines[k]):
                call_idx = k
            elif call_idx is not None and re.search(r"(balances\s*\[.*\]\s*=\s*0|\-=\s*)", new_lines[k]):
                effect_idx = k
                break

        if call_idx is not None and effect_idx is not None:
            effect_line = new_lines.pop(effect_idx)
            new_lines.insert(call_idx, effect_line)

        # Add nonReentrant modifier to function signature if not present
        if "nonReentrant" not in new_lines[fn_start]:
            new_lines[fn_start] = re.sub(
                r"\)\s*(external|public)(\s+payable)?\s*\{",
                r") \1\2 nonReentrant {",
                new_lines[fn_start],
            )

        # Add _locked + modifier nonReentrant if not present in contract
        joined_so_far = "\n".join(new_lines)
        if "modifier nonReentrant" not in joined_so_far:
            contract_idx = _find_contract_open_line(new_lines, fn_start)
            if contract_idx is not None:
                guard_block = [
                    "    bool private _locked;",
                    "",
                    "    modifier nonReentrant() {",
                    '        require(!_locked, "Reentrant call");',
                    "        _locked = true;",
                    "        _;",
                    "        _locked = false;",
                    "    }",
                ]
                insert_at = contract_idx + 1
                new_lines = new_lines[:insert_at] + guard_block + new_lines[insert_at:]

        patched = "\n".join(new_lines)
        fix_expl = (
            "Moved the state balance update ahead of the external `.call{value: ...}` interaction "
            "(Checks-Effects-Interactions pattern) and added a `nonReentrant` mutex guard to block "
            "recursive reentry during Ether transfers."
        )
        return patched, root_cause, fix_expl, 0.92

    # 2. Unsafe tx.origin
    if detector == "tx-origin":
        new_lines = list(lines)
        idx = max(0, min(len(new_lines) - 1, line_start - 1))
        if "tx.origin" in new_lines[idx]:
            new_lines[idx] = new_lines[idx].replace("tx.origin", "msg.sender")
        else:
            new_lines = [ln.replace("tx.origin", "msg.sender") for ln in new_lines]
        patched = "\n".join(new_lines)
        fix_expl = (
            "Replaced `tx.origin` with `msg.sender` so authorization checks verify the immediate "
            "caller rather than the transaction originator, preventing phishing contract relay attacks."
        )
        return patched, root_cause, fix_expl, 0.94

    # 3. Unchecked .send()
    if detector == "unchecked-send":
        new_lines = list(lines)
        idx = max(0, min(len(new_lines) - 1, line_start - 1))
        target_line = new_lines[idx]
        indent = target_line[: len(target_line) - len(target_line.lstrip())]
        m = re.search(r"(.+?)\.send\s*\((.+)\)\s*;", target_line.strip())
        if m:
            recipient = m.group(1).strip()
            amount = m.group(2).strip()
            replacement = [
                f'{indent}(bool sent, ) = payable({recipient}).call{{value: {amount}}}("");',
                f'{indent}require(sent, "ETH transfer failed");',
            ]
            new_lines = new_lines[:idx] + replacement + new_lines[idx + 1 :]
        patched = "\n".join(new_lines)
        fix_expl = (
            "Replaced `.send(...)` with `.call{value: ...}(\"\")` and enforced the boolean return "
            "value with `require(sent, ...)` so failed Ether transfers revert deterministically."
        )
        return patched, root_cause, fix_expl, 0.91

    # 4. Unchecked low-level call
    if detector == "unchecked-lowlevel":
        new_lines = list(lines)
        idx = max(0, min(len(new_lines) - 1, line_start - 1))
        target_line = new_lines[idx]
        indent = target_line[: len(target_line) - len(target_line.lstrip())]
        stripped = target_line.strip()
        if ".call" in stripped and not stripped.startswith("(bool"):
            expr = stripped.rstrip(";")
            new_lines[idx : idx + 1] = [
                f"{indent}(bool ok, ) = {expr};",
                f'{indent}require(ok, "External call failed");',
            ]
        patched = "\n".join(new_lines)
        fix_expl = (
            "Captured the boolean success flag returned by the low-level `.call` and added "
            "`require(ok, ...)` to prevent silent execution after failed external calls."
        )
        return patched, root_cause, fix_expl, 0.88

    # 5. Missing zero-address validation
    if detector == "missing-zero-check":
        fn_start, fn_end = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)
        param_match = re.search(r"address\s+(\w+)", new_lines[fn_start])
        param_name = param_match.group(1) if param_match else "newOwner"
        insert_pos = fn_start + 1
        for k in range(fn_start + 1, fn_end + 1):
            if "require(" in new_lines[k]:
                insert_pos = k + 1
        indent = "        "
        if insert_pos < len(new_lines):
            leading = new_lines[insert_pos][: len(new_lines[insert_pos]) - len(new_lines[insert_pos].lstrip())]
            if leading:
                indent = leading
        new_lines.insert(
            insert_pos,
            f'{indent}require({param_name} != address(0), "Zero address not allowed");',
        )
        patched = "\n".join(new_lines)
        fix_expl = (
            f"Added an explicit `require({param_name} != address(0), ...)` validation check before "
            "updating the address state variable so ownership or critical roles cannot be burned."
        )
        return patched, root_cause, fix_expl, 0.93

    # 6. Controlled delegatecall
    if detector == "controlled-delegatecall":
        fn_start, fn_end = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)
        contract_idx = _find_contract_open_line(new_lines, fn_start)

        # Look for parameter passed into delegatecall
        call_line = new_lines[max(0, min(len(new_lines) - 1, line_start - 1))]
        target_var_match = re.search(r"(\w+)\.delegatecall\(", call_line)
        target_var = target_var_match.group(1) if target_var_match else "target"

        if contract_idx is not None and "trustedImplementation" not in "\n".join(new_lines):
            impl_fields = [
                "    address public immutable trustedImplementation;",
            ]
            # Add trustedImplementation param or default guard safely
            has_owner = "address public owner" in "\n".join(new_lines)
            if not has_owner:
                impl_fields.append("    address public owner;")
            new_lines = new_lines[: contract_idx + 1] + impl_fields + new_lines[contract_idx + 1 :]
            fn_start += len(impl_fields)
            fn_end += len(impl_fields)

            # Update constructor if present to initialize trustedImplementation
            ctor_idx = None
            for i, ln in enumerate(new_lines):
                if "constructor(" in ln:
                    ctor_idx = i
                    break
            if ctor_idx is not None and "trustedImplementation =" not in "\n".join(new_lines):
                new_lines[ctor_idx] = re.sub(
                    r"constructor\s*\(([^)]*)\)",
                    lambda m: (
                        f"constructor({m.group(1)}, address _trustedImplementation)"
                        if m.group(1).strip()
                        else "constructor(address _trustedImplementation)"
                    ),
                    new_lines[ctor_idx],
                )
                new_lines.insert(ctor_idx + 1, "        trustedImplementation = _trustedImplementation;")
                if ctor_idx < fn_start:
                    fn_start += 1
                    fn_end += 1

        indent = "        "
        guard_lines = []
        if "owner" in "\n".join(new_lines):
            guard_lines.append(f'{indent}require(msg.sender == owner, "Not authorized");')
        guard_lines.append(
            f'{indent}require({target_var} == trustedImplementation && trustedImplementation != address(0), "Untrusted implementation");'
        )
        new_lines = new_lines[: fn_start + 1] + guard_lines + new_lines[fn_start + 1 :]
        patched = "\n".join(new_lines)
        fix_expl = (
            "Constrained `delegatecall` to an immutable `trustedImplementation` address and enforced "
            "caller authorization (`msg.sender == owner`), preventing arbitrary storage-context hijacking."
        )
        return patched, root_cause, fix_expl, 0.87

    # 7. External calls inside loop (Pull-over-Push)
    if detector == "calls-loop":
        fn_start, fn_end = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)
        contract_idx = _find_contract_open_line(new_lines, fn_start)
        if contract_idx is not None and "pendingWithdrawals" not in "\n".join(new_lines):
            new_lines.insert(contract_idx + 1, "    mapping(address => uint256) public pendingWithdrawals;")
            fn_start += 1
            fn_end += 1

        for k in range(fn_start, fn_end + 1):
            m = re.search(r"payable\(([^)]+)\)\.transfer\(([^)]+)\)\s*;", new_lines[k])
            if m:
                indent = new_lines[k][: len(new_lines[k]) - len(new_lines[k].lstrip())]
                recip = m.group(1).strip()
                amt = m.group(2).strip()
                new_lines[k] = f"{indent}pendingWithdrawals[{recip}] += {amt};"

        if "function claimRefund" not in "\n".join(new_lines):
            pull_fn = [
                "",
                "    function claimRefund() external {",
                "        uint256 amount = pendingWithdrawals[msg.sender];",
                '        require(amount > 0, "Nothing to claim");',
                "        pendingWithdrawals[msg.sender] = 0;",
                '        (bool ok, ) = payable(msg.sender).call{value: amount}("");',
                '        require(ok, "Transfer failed");',
                "    }",
            ]
            new_lines = new_lines[: fn_end + 1] + pull_fn + new_lines[fn_end + 1 :]
        patched = "\n".join(new_lines)
        fix_expl = (
            "Replaced push-based Ether transfers inside the loop with the Pull-over-Push pattern "
            "(`pendingWithdrawals` + `claimRefund()`), eliminating loop griefing and gas-limit DoS."
        )
        return patched, root_cause, fix_expl, 0.88

    # 8. Outdated Solidity compiler pragma
    if detector == "solc-version":
        new_lines = list(lines)
        idx = max(0, min(len(new_lines) - 1, line_start - 1))
        new_lines[idx] = "pragma solidity 0.8.20;"
        patched = "\n".join(new_lines)
        fix_expl = (
            "Upgraded the compiler pragma to `pragma solidity 0.8.20;` to enable built-in checked "
            "arithmetic and modern compiler safety guarantees."
        )
        return patched, root_cause, fix_expl, 0.95

    # 9. Unprotected selfdestruct
    if detector == "suicidal":
        fn_start, _ = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)
        if "owner" in "\n".join(new_lines) and "msg.sender == owner" not in new_lines[fn_start + 1]:
            new_lines.insert(fn_start + 1, '        require(msg.sender == owner, "Only owner");')
        patched = "\n".join(new_lines)
        fix_expl = (
            "Added `require(msg.sender == owner, ...)` access control before `selfdestruct`. "
            "Note: `selfdestruct` is deprecated under EIP-6780 and should be replaced with Pausable logic."
        )
        return patched, root_cause, fix_expl, 0.82

    # 10. Block timestamp dependence
    if detector == "timestamp":
        fn_start, fn_end = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)
        idx = max(0, min(len(new_lines) - 1, line_start - 1))
        if "block.timestamp" in new_lines[idx]:
            new_lines[idx] = new_lines[idx].replace("block.timestamp", "block.number")
            new_lines.insert(
                idx,
                "        // Note: Replaced block.timestamp; integrate Chainlink VRF for production randomness.",
            )
        patched = "\n".join(new_lines)
        fix_expl = (
            "Removed direct `block.timestamp` modulo usage to avoid miner timestamp manipulation. "
            "For production lotteries, integrate verifiable off-chain randomness (e.g., Chainlink VRF)."
        )
        return patched, root_cause, fix_expl, 0.72

    # 11. Front-running AI observation
    if detector == "ai-front-running-risk":
        fn_start, _ = _find_enclosing_function_bounds(lines, line_start)
        new_lines = list(lines)
        contract_idx = _find_contract_open_line(new_lines, fn_start)
        if contract_idx is not None and "commits" not in "\n".join(new_lines):
            commit_block = [
                "    mapping(address => bytes32) public commits;",
                "",
                "    function commitAnswer(bytes32 commitment) external {",
                "        commits[msg.sender] = commitment;",
                "    }",
            ]
            new_lines = new_lines[: contract_idx + 1] + commit_block + new_lines[contract_idx + 1 :]
        patched = "\n".join(new_lines)
        fix_expl = (
            "Added a `commits` mapping and `commitAnswer(bytes32)` step to support a two-phase "
            "Commit-Reveal workflow instead of exposing plaintext answers in the public mempool."
        )
        return patched, root_cause, fix_expl, 0.75

    # Fallback: add safe defensive guidance comment cleanly without corrupting Solidity syntax
    new_lines = list(lines)
    idx = max(0, min(len(new_lines) - 1, line_start - 1))
    indent = new_lines[idx][: len(new_lines[idx]) - len(new_lines[idx].lstrip())]
    new_lines.insert(idx, f"{indent}// TODO(Vulnora AutoFix): Manual review required for {detector} - {finding.get('remediation', '')}")
    patched = "\n".join(new_lines)
    fix_expl = (
        f"No automated AST transformation exists for detector `{detector}`. Added an inline review "
        "marker; verify manually before accepting."
    )
    return patched, root_cause, fix_expl, 0.45


async def generate_autofix_patch(scan: dict, finding: dict) -> dict:
    """
    Generate an AutoFix patch for `finding` in `scan`, validate compilation honestly,
    and run security re-analysis on the patched Solidity source.
    """
    original_code = scan["source_code"]
    patched_code: Optional[str] = None
    root_cause_expl = finding.get("root_cause", "")
    fix_expl = finding.get("remediation", "")
    confidence = 0.85
    ai_model = f"{settings.AI_MODEL_NAME} (local-fallback)"
    is_ai_fallback = True

    # Try external fine-tuned Qwen2.5-Coder endpoint if configured
    if settings.AI_INFERENCE_URL:
        try:
            prompt = (
                "You are Vulnora AI, a Solidity security remediation assistant.\n"
                f"Vulnerability: {finding.get('title')} (detector: {finding.get('detector')}, "
                f"severity: {finding.get('vulnora_severity')}, line {finding.get('line_start')}).\n"
                f"Description: {finding.get('description')}\n"
                "Return ONLY valid JSON with keys: patched_code (complete Solidity file), "
                "root_cause_explanation, fix_explanation, confidence (0..1).\n\n"
                f"Contract:\n{original_code}"
            )
            headers = {"Content-Type": "application/json"}
            if settings.AI_INFERENCE_API_KEY:
                headers["Authorization"] = f"Bearer {settings.AI_INFERENCE_API_KEY}"

            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(
                    settings.AI_INFERENCE_URL,
                    headers=headers,
                    json={
                        "model": settings.AI_MODEL_NAME,
                        "messages": [{"role": "user", "content": prompt}],
                        "max_tokens": 1800,
                        "temperature": 0.1,
                    },
                )
                if resp.status_code == 200:
                    raw_text = resp.json()["choices"][0]["message"]["content"].strip()
                    json_match = re.search(r"\{.*\}", raw_text, flags=re.DOTALL)
                    if json_match:
                        parsed = json.loads(json_match.group(0))
                        candidate_code = parsed.get("patched_code", "").strip()
                        if candidate_code and "contract " in candidate_code:
                            patched_code = candidate_code
                            root_cause_expl = parsed.get("root_cause_explanation") or root_cause_expl
                            fix_expl = parsed.get("fix_explanation") or fix_expl
                            confidence = float(parsed.get("confidence", 0.85))
                            ai_model = settings.AI_MODEL_NAME
                            is_ai_fallback = False
        except Exception as exc:
            logger.warning("External AI AutoFix request failed, falling back locally: %s", exc)

    if patched_code is None:
        patched_code, root_cause_expl, fix_expl, confidence = _apply_deterministic_patch(
            original_code, finding
        )

    diff_lines, changed_lines = compute_line_diff(original_code, patched_code)

    # 1. Real compiler validation (never invented)
    compiler_validation = validate_solidity_compilation(patched_code)

    # 2. Post-patch security re-analysis
    target_detector = finding.get("detector")
    orig_matching_count = sum(
        1 for f in scan.get("findings", [])
        if f.get("detector") == target_detector and f.get("review_status") != "false_positive"
    )
    orig_detectors = {
        f.get("detector")
        for f in scan.get("findings", [])
        if f.get("review_status") != "false_positive"
    }

    if compiler_validation["status"] == "compile_failed":
        post_patch_analysis = {
            "executed": False,
            "engine": "none",
            "risk_score": scan.get("risk_score", 0),
            "risk_grade": scan.get("risk_grade", "Unknown"),
            "total_findings": scan.get("total_findings", 0),
            "original_finding_status": "validation_failed",
            "remaining_matching_findings": orig_matching_count,
            "newly_introduced_findings": [],
            "summary": (
                "Patched code failed Solidity compilation validation; security verification "
                "cannot claim the vulnerability is resolved."
            ),
        }
    else:
        post_findings_raw, post_engine = run_slither_analysis(patched_code)
        post_findings = deduplicate_findings(post_findings_raw)
        post_score, post_grade, _ = calculate_risk_score(post_findings)

        remaining_matching = sum(
            1 for f in post_findings if f.get("detector") == target_detector
        )
        new_findings = [
            {
                "detector": f.get("detector"),
                "title": f.get("title"),
                "severity": f.get("vulnora_severity"),
                "line_start": f.get("line_start"),
            }
            for f in post_findings
            if f.get("detector") not in orig_detectors
        ]

        if patched_code.strip() == original_code.strip():
            status = "unresolved"
            summary = "Patch made no effective changes to the contract source."
        elif remaining_matching == 0 and len(new_findings) == 0:
            status = "resolved"
            summary = (
                f"Post-patch re-analysis ({post_engine}) found 0 remaining `{target_detector}` "
                f"issues. Risk score moved from {scan.get('risk_score')} to {post_score}/100."
            )
        elif remaining_matching < orig_matching_count or (
            remaining_matching == 0 and len(new_findings) > 0
        ):
            status = "partially_resolved"
            summary = (
                f"Post-patch re-analysis ({post_engine}) reduced `{target_detector}` occurrences "
                f"from {orig_matching_count} to {remaining_matching}, with {len(new_findings)} "
                f"new observation(s). Risk score: {post_score}/100."
            )
        else:
            status = "unresolved"
            summary = (
                f"Post-patch re-analysis ({post_engine}) still reports {remaining_matching} "
                f"`{target_detector}` finding(s). Risk score: {post_score}/100."
            )

        if compiler_validation["status"] == "compiler_unavailable":
            summary += " (Compilation check skipped because solc binary is unavailable on host.)"

        post_patch_analysis = {
            "executed": True,
            "engine": post_engine,
            "risk_score": post_score,
            "risk_grade": post_grade,
            "total_findings": len(post_findings),
            "original_finding_status": status,
            "remaining_matching_findings": remaining_matching,
            "newly_introduced_findings": new_findings,
            "summary": summary,
        }

    return {
        "original_code": original_code,
        "patched_code": patched_code,
        "changed_lines": changed_lines,
        "diff_lines": diff_lines,
        "root_cause_explanation": root_cause_expl,
        "fix_explanation": fix_expl,
        "confidence": round(confidence, 2),
        "ai_model": ai_model,
        "is_ai_fallback": is_ai_fallback,
        "compiler_validation": compiler_validation,
        "post_patch_analysis": post_patch_analysis,
    }
