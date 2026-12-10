import logging
import re
import uuid
from typing import Dict, List
import httpx

from app.core.config import settings

logger = logging.getLogger("vulnora.threat_model")

STATE_KEYWORDS = {
    "owner",
    "admin",
    "governance",
    "balances",
    "balance",
    "locked",
    "paused",
    "players",
    "implementation",
    "trustedimplementation",
    "pendingwithdrawals",
    "commits",
    "totalsupply",
    "allowance",
}


def _parse_solidity_structure(source_code: str) -> dict:
    """
    Parse Solidity source code to extract state variables, modifiers, functions,
    access-control checks, state mutations, and external/dangerous operations.
    """
    lines = source_code.splitlines()
    state_vars: list[dict] = []
    modifiers: dict[str, dict] = {}
    functions: list[dict] = []

    in_function = False
    fn_brace_depth = 0
    current_fn: dict | None = None
    in_modifier = False
    mod_brace_depth = 0
    current_mod: dict | None = None
    contract_brace_depth = 0

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue

        # Track modifier blocks
        mod_match = re.match(r"modifier\s+(\w+)\s*\([^)]*\)\s*\{?", stripped)
        if mod_match and not in_function:
            in_modifier = True
            mod_brace_depth = stripped.count("{") - stripped.count("}")
            current_mod = {
                "name": mod_match.group(1),
                "line_start": idx,
                "line_end": idx,
                "checks": [],
            }
            if "msg.sender" in stripped:
                current_mod["checks"].append("msg.sender")
            if "tx.origin" in stripped:
                current_mod["checks"].append("tx.origin")
            if mod_brace_depth <= 0 and "}" in stripped:
                in_modifier = False
                modifiers[current_mod["name"]] = current_mod
                current_mod = None
            continue

        if in_modifier and current_mod:
            mod_brace_depth += stripped.count("{") - stripped.count("}")
            if "msg.sender" in stripped:
                current_mod["checks"].append("msg.sender")
            if "tx.origin" in stripped:
                current_mod["checks"].append("tx.origin")
            current_mod["line_end"] = idx
            if mod_brace_depth <= 0:
                in_modifier = False
                modifiers[current_mod["name"]] = current_mod
                current_mod = None
            continue

        # Track function / fallback / receive blocks
        fn_match = re.match(
            r"(function\s+(\w+)|receive\s*\(\)|fallback\s*\(\)|constructor)\s*\([^)]*\)\s*(.*)",
            stripped,
        )
        if fn_match and not in_function:
            sig_full = stripped
            fn_name = fn_match.group(2)
            if not fn_name:
                if stripped.startswith("receive"):
                    fn_name = "receive()"
                elif stripped.startswith("fallback"):
                    fn_name = "fallback()"
                else:
                    fn_name = "constructor"

            visibility = "public"
            if re.search(r"\bexternal\b", sig_full):
                visibility = "external"
            elif re.search(r"\bpublic\b", sig_full):
                visibility = "public"
            elif re.search(r"\binternal\b", sig_full):
                visibility = "internal"
            elif re.search(r"\bprivate\b", sig_full):
                visibility = "private"

            is_payable = bool(re.search(r"\bpayable\b", sig_full))
            is_view = bool(re.search(r"\b(view|pure)\b", sig_full))
            applied_mods = [m for m in modifiers if re.search(rf"\b{re.escape(m)}\b", sig_full)]

            in_function = True
            fn_brace_depth = stripped.count("{") - stripped.count("}")
            current_fn = {
                "name": fn_name,
                "visibility": visibility,
                "is_payable": is_payable,
                "is_view": is_view,
                "is_entry_point": visibility in ("external", "public") and fn_name != "constructor",
                "modifiers": applied_mods,
                "access_checks": [],
                "writes_state": [],
                "reads_state": [],
                "external_calls": [],
                "dangerous_ops": [],
                "line_start": idx,
                "line_end": idx,
            }
            for mod_name in applied_mods:
                for chk in modifiers[mod_name]["checks"]:
                    current_fn["access_checks"].append(f"{mod_name} ({chk})")

            if "{" in stripped and fn_brace_depth <= 0:
                in_function = False
                functions.append(current_fn)
                current_fn = None
            continue

        if in_function and current_fn:
            fn_brace_depth += stripped.count("{") - stripped.count("}")
            current_fn["line_end"] = idx

            if "require(" in stripped and "msg.sender" in stripped:
                current_fn["access_checks"].append(f"require(msg.sender) @L{idx}")
            if "tx.origin" in stripped:
                current_fn["access_checks"].append(f"tx.origin @L{idx}")
                current_fn["dangerous_ops"].append({"op": "tx.origin", "line": idx, "code": stripped})

            if ".call" in stripped:
                current_fn["external_calls"].append({"type": "low-level call", "line": idx, "code": stripped})
            if ".delegatecall(" in stripped:
                current_fn["external_calls"].append({"type": "delegatecall", "line": idx, "code": stripped})
                current_fn["dangerous_ops"].append({"op": "delegatecall", "line": idx, "code": stripped})
            if ".send(" in stripped:
                current_fn["external_calls"].append({"type": "send", "line": idx, "code": stripped})
            if ".transfer(" in stripped:
                current_fn["external_calls"].append({"type": "transfer", "line": idx, "code": stripped})
            if "selfdestruct(" in stripped or "suicide(" in stripped:
                current_fn["dangerous_ops"].append({"op": "selfdestruct", "line": idx, "code": stripped})
            if "block.timestamp" in stripped:
                current_fn["dangerous_ops"].append({"op": "block.timestamp", "line": idx, "code": stripped})
            if re.search(r"\b(for|while)\s*\(", stripped):
                current_fn["dangerous_ops"].append({"op": "unbounded-loop", "line": idx, "code": stripped})

            # Detect state variable reads & writes
            for sv in state_vars:
                sv_name = sv["name"]
                if re.search(rf"\b{re.escape(sv_name)}\b(\[[^\]]+\])?\s*(\+|-|\*|/)?=", stripped) and "==" not in stripped:
                    if sv_name not in current_fn["writes_state"]:
                        current_fn["writes_state"].append(sv_name)
                elif re.search(rf"\b{re.escape(sv_name)}\b", stripped):
                    if sv_name not in current_fn["reads_state"]:
                        current_fn["reads_state"].append(sv_name)

            if fn_brace_depth <= 0 and "}" in stripped:
                in_function = False
                functions.append(current_fn)
                current_fn = None
            continue

        # Contract-level state variable declarations
        contract_brace_depth += stripped.count("{") - stripped.count("}")
        if not in_function and not in_modifier and ";" in stripped:
            sv_match = re.match(
                r"^(mapping\s*\([^;]+\)|address(?:\s+payable)?|uint\d*|int\d*|bool|bytes\d*|string)\s+(?:public\s+|private\s+|internal\s+|immutable\s+|constant\s+)*(\w+)",
                stripped,
            )
            if sv_match:
                sv_type = sv_match.group(1)
                sv_name = sv_match.group(2)
                is_sensitive = (
                    sv_name.lower() in STATE_KEYWORDS
                    or "mapping" in sv_type
                    or "address" in sv_type
                    or "owner" in sv_name.lower()
                    or "balance" in sv_name.lower()
                )
                state_vars.append({
                    "name": sv_name,
                    "type": sv_type,
                    "line": idx,
                    "sensitive": is_sensitive,
                })

    return {
        "state_variables": state_vars,
        "modifiers": list(modifiers.values()),
        "functions": functions,
    }


async def generate_threat_model(scan: dict) -> dict:
    """
    Construct a Threat Model and interactive Attack Path Graph strictly grounded
    in Solidity AST/structural parsing and static-analysis findings.
    Distinguishes `confirmed_finding_backed`, `ai_observation`, and `theoretical_attack_path`.
    """
    source_code = scan["source_code"]
    findings = [
        f for f in scan.get("findings", [])
        if f.get("review_status") != "false_positive"
    ]
    parsed = _parse_solidity_structure(source_code)

    entry_points = [fn for fn in parsed["functions"] if fn["is_entry_point"]]
    privileged_functions = [
        fn for fn in parsed["functions"]
        if fn["access_checks"] or fn["modifiers"]
    ]
    sensitive_state_variables = [
        sv for sv in parsed["state_variables"] if sv["sensitive"]
    ] or parsed["state_variables"]

    external_calls = []
    dangerous_operations = []
    for fn in parsed["functions"]:
        for ec in fn["external_calls"]:
            external_calls.append({**ec, "function": fn["name"]})
        for dop in fn["dangerous_ops"]:
            dangerous_operations.append({**dop, "function": fn["name"]})

    # Build interactive graph nodes & edges
    nodes: list[dict] = [
        {
            "id": "actor_external",
            "label": "External Caller",
            "node_type": "actor",
            "line_start": 1,
            "line_end": 1,
            "visibility": "untrusted",
            "risk_level": "Info",
            "details": "Any unprivileged EOA or malicious smart contract interacting with public/external entry points.",
        }
    ]
    if privileged_functions:
        nodes.append({
            "id": "actor_owner",
            "label": "Privileged Admin / Owner",
            "node_type": "actor",
            "line_start": 1,
            "line_end": 1,
            "visibility": "privileged",
            "risk_level": "Info",
            "details": "Authorized account controlling admin modifiers or ownership checks.",
        })

    edges: list[dict] = []

    def add_edge(src: str, dst: str, label: str, edge_type: str = "flow"):
        edges.append({
            "id": f"e_{len(edges) + 1}",
            "source": src,
            "target": dst,
            "label": label,
            "edge_type": edge_type,
        })

    # Entry point nodes
    fn_node_ids: dict[str, str] = {}
    for fn in entry_points:
        nid = f"fn_{fn['name']}"
        fn_node_ids[fn["name"]] = nid
        matching_findings = [
            f for f in findings
            if fn["line_start"] <= f.get("line_start", 0) <= fn["line_end"]
        ]
        highest_sev = matching_findings[0]["vulnora_severity"] if matching_findings else (
            "Medium" if fn["external_calls"] or fn["dangerous_ops"] else "Low"
        )
        nodes.append({
            "id": nid,
            "label": f"{fn['name']}()",
            "node_type": "entry_point",
            "line_start": fn["line_start"],
            "line_end": fn["line_end"],
            "visibility": fn["visibility"] + (" payable" if fn["is_payable"] else ""),
            "risk_level": highest_sev,
            "details": (
                f"Lines {fn['line_start']}-{fn['line_end']} | "
                f"Checks: {', '.join(fn['access_checks']) or 'None'}"
            ),
        })
        if fn["access_checks"]:
            guard_id = f"guard_{fn['name']}"
            has_tx_origin = any("tx.origin" in c for c in fn["access_checks"])
            nodes.append({
                "id": guard_id,
                "label": fn["access_checks"][0],
                "node_type": "access_control",
                "line_start": fn["line_start"],
                "line_end": fn["line_end"],
                "risk_level": "High" if has_tx_origin else "Low",
                "details": f"Access-control mechanism protecting {fn['name']}().",
            })
            add_edge("actor_owner", guard_id, "authorized", "control")
            if has_tx_origin:
                add_edge("actor_external", guard_id, "phishing relay", "attack")
            add_edge(guard_id, nid, "gates", "control")
        else:
            add_edge("actor_external", nid, "calls", "flow")

        # External call nodes per function
        for idx_ec, ec in enumerate(fn["external_calls"]):
            ec_id = f"ext_{fn['name']}_{idx_ec}"
            nodes.append({
                "id": ec_id,
                "label": f"{ec['type']} @L{ec['line']}",
                "node_type": "external_call",
                "line_start": ec["line"],
                "line_end": ec["line"],
                "risk_level": "Critical" if ec["type"] == "delegatecall" else "High",
                "details": ec["code"],
            })
            add_edge(nid, ec_id, "invokes", "interaction")

        # Dangerous op nodes (non-external-call ops like timestamp, selfdestruct)
        for idx_op, dop in enumerate(fn["dangerous_ops"]):
            if dop["op"] in ("delegatecall",):
                continue
            op_id = f"op_{fn['name']}_{idx_op}"
            nodes.append({
                "id": op_id,
                "label": f"{dop['op']} @L{dop['line']}",
                "node_type": "external_call",
                "line_start": dop["line"],
                "line_end": dop["line"],
                "risk_level": "Critical" if dop["op"] == "selfdestruct" else "Medium",
                "details": dop["code"],
            })
            add_edge(nid, op_id, "executes", "interaction")

    # Sensitive state variable nodes
    state_node_ids: dict[str, str] = {}
    for sv in sensitive_state_variables:
        sid = f"state_{sv['name']}"
        state_node_ids[sv["name"]] = sid
        nodes.append({
            "id": sid,
            "label": sv["name"],
            "node_type": "state_var",
            "line_start": sv["line"],
            "line_end": sv["line"],
            "risk_level": "Medium" if sv["sensitive"] else "Info",
            "details": f"{sv['type']} {sv['name']} (line {sv['line']})",
        })
        for fn in entry_points:
            nid = fn_node_ids[fn["name"]]
            if sv["name"] in fn["writes_state"]:
                add_edge(nid, sid, "mutates", "state_write")
            elif sv["name"] in fn["reads_state"]:
                add_edge(nid, sid, "reads", "state_read")

    # Finding nodes linked to functions
    finding_node_ids: dict[str, str] = {}
    for f in findings:
        fid = f"finding_{f['id']}"
        finding_node_ids[f["id"]] = fid
        nodes.append({
            "id": fid,
            "label": f"{f['detector']} (L{f['line_start']})",
            "node_type": "finding",
            "line_start": f["line_start"],
            "line_end": f["line_end"],
            "risk_level": f["vulnora_severity"],
            "details": f["title"],
        })
        linked_fn = None
        for fn in entry_points:
            if fn["line_start"] <= f.get("line_start", 0) <= fn["line_end"]:
                linked_fn = fn
                break
        if linked_fn:
            add_edge(fn_node_ids[linked_fn["name"]], fid, "triggers", "finding")

    # Synthesize Attack Paths strictly separated by evidence classification
    attack_paths: list[dict] = []

    for f in findings:
        f_line = int(f.get("line_start", 1))
        enclosing_fn = next(
            (fn for fn in entry_points if fn["line_start"] <= f_line <= fn["line_end"]),
            None,
        )
        src_type = f.get("source", "analyzer_reported")
        classification = (
            "ai_observation"
            if src_type == "ai_observation"
            else "confirmed_finding_backed"
        )

        seq = ["actor_external"]
        code_lines = [f_line]
        if enclosing_fn:
            if enclosing_fn["access_checks"] and f["detector"] == "tx-origin":
                seq.append(f"guard_{enclosing_fn['name']}")
            seq.append(fn_node_ids[enclosing_fn["name"]])
            code_lines.extend([enclosing_fn["line_start"], enclosing_fn["line_end"]])
            for idx_ec, _ in enumerate(enclosing_fn["external_calls"]):
                seq.append(f"ext_{enclosing_fn['name']}_{idx_ec}")
                break
            for sv_name in enclosing_fn["writes_state"][:1]:
                if sv_name in state_node_ids:
                    seq.append(state_node_ids[sv_name])
        seq.append(finding_node_ids[f["id"]])

        preconditions = _derive_preconditions(f["detector"], enclosing_fn)
        impact = _derive_impact(f["detector"], f["vulnora_severity"])
        evidence_tag = (
            f"Confirmed by static detector `{f['detector']}` at line {f_line} "
            f"(confidence: {f.get('confidence', 'Medium')})."
            if classification == "confirmed_finding_backed"
            else f"AI heuristic observation `{f['detector']}` at line {f_line}; requires manual verification."
        )

        attack_paths.append({
            "id": str(uuid.uuid4())[:8],
            "title": f"{f['title']} via {enclosing_fn['name'] + '()' if enclosing_fn else 'contract entry'}",
            "risk_level": f["vulnora_severity"] if f["vulnora_severity"] != "Informational" else "Low",
            "classification": classification,
            "confidence": float(f.get("ai_confidence", 0.85)),
            "node_sequence": list(dict.fromkeys(seq)),
            "code_lines": sorted(set(code_lines)),
            "preconditions": preconditions,
            "impact": impact,
            "supporting_evidence": evidence_tag,
            "mitigation": f.get("remediation", "Apply secure Solidity remediation pattern."),
            "linked_finding_ids": [f["id"]],
        })

    # Add theoretical attack-surface paths for unflagged external/privileged entry points
    for fn in entry_points:
        already_flagged = any(
            fn["line_start"] <= f.get("line_start", 0) <= fn["line_end"]
            for f in findings
        )
        if already_flagged:
            continue
        if fn["access_checks"] and fn["writes_state"]:
            sv_name = fn["writes_state"][0]
            seq = ["actor_owner", f"guard_{fn['name']}", fn_node_ids[fn["name"]]]
            if sv_name in state_node_ids:
                seq.append(state_node_ids[sv_name])
            attack_paths.append({
                "id": str(uuid.uuid4())[:8],
                "title": f"Theoretical Privilege Abuse in {fn['name']}()",
                "risk_level": "Low",
                "classification": "theoretical_attack_path",
                "confidence": 0.40,
                "node_sequence": seq,
                "code_lines": [fn["line_start"], fn["line_end"]],
                "preconditions": (
                    "Only reachable if the authorized owner/admin private key is compromised "
                    "or governance controls fail. Static analysis found no broken access control."
                ),
                "impact": f"Authorized caller can mutate sensitive state variable `{sv_name}`.",
                "supporting_evidence": (
                    f"Structural analysis only: `{fn['name']}()` modifies `{sv_name}` under guard "
                    f"`{', '.join(fn['access_checks'])}`. Not a confirmed vulnerability."
                ),
                "mitigation": "Use a multi-sig wallet or TimelockController for privileged state changes.",
                "linked_finding_ids": [],
            })
        elif fn["is_payable"] or fn["external_calls"]:
            seq = ["actor_external", fn_node_ids[fn["name"]]]
            for sv_name in fn["writes_state"][:1]:
                if sv_name in state_node_ids:
                    seq.append(state_node_ids[sv_name])
            attack_paths.append({
                "id": str(uuid.uuid4())[:8],
                "title": f"Public Entry Point Surface: {fn['name']}()",
                "risk_level": "Low",
                "classification": "theoretical_attack_path",
                "confidence": 0.35,
                "node_sequence": seq,
                "code_lines": [fn["line_start"], fn["line_end"]],
                "preconditions": "Callable by any external account; no static vulnerability was detected on this path.",
                "impact": "Exposed public attack surface for value deposit or state interaction.",
                "supporting_evidence": (
                    f"Structural mapping of `{fn['name']}()` (lines {fn['line_start']}-{fn['line_end']}). "
                    "Theoretical surface only — no exploit evidence found."
                ),
                "mitigation": "Maintain invariant and fuzz tests (Foundry) covering edge inputs.",
                "linked_finding_ids": [],
            })

    # Optional external AI threat summary enrichment (never overrides confirmed evidence)
    ai_model = f"{settings.AI_MODEL_NAME} (local-fallback)"
    is_ai_fallback = True
    confirmed_count = sum(1 for ap in attack_paths if ap["classification"] == "confirmed_finding_backed")
    theoretical_count = sum(1 for ap in attack_paths if ap["classification"] == "theoretical_attack_path")

    summary = (
        f"Mapped {len(entry_points)} external/public entry point(s), {len(privileged_functions)} "
        f"access-controlled function(s), {len(sensitive_state_variables)} sensitive state variable(s), "
        f"and {len(external_calls)} external call site(s). Identified {confirmed_count} finding-backed "
        f"attack path(s) and {theoretical_count} theoretical surface path(s)."
    )

    if settings.AI_INFERENCE_URL:
        try:
            prompt = (
                "Summarize the primary attack surface and privilege boundaries of this Solidity contract "
                f"in 2 concise sentences. Confirmed findings: {confirmed_count}. Code:\n{source_code[:2000]}"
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
                        "max_tokens": 180,
                        "temperature": 0.2,
                    },
                )
                if resp.status_code == 200:
                    summary = resp.json()["choices"][0]["message"]["content"].strip()
                    ai_model = settings.AI_MODEL_NAME
                    is_ai_fallback = False
        except Exception as exc:
            logger.warning("External AI threat summary failed, using deterministic summary: %s", exc)

    return {
        "summary": summary,
        "entry_points": [
            {
                "name": fn["name"],
                "visibility": fn["visibility"],
                "payable": fn["is_payable"],
                "line_start": fn["line_start"],
                "line_end": fn["line_end"],
                "access_checks": fn["access_checks"],
            }
            for fn in entry_points
        ],
        "privileged_functions": [
            {
                "name": fn["name"],
                "modifiers": fn["modifiers"],
                "access_checks": fn["access_checks"],
                "line_start": fn["line_start"],
                "line_end": fn["line_end"],
            }
            for fn in privileged_functions
        ],
        "sensitive_state_variables": sensitive_state_variables,
        "external_calls": external_calls,
        "dangerous_operations": dangerous_operations,
        "nodes": nodes,
        "edges": edges,
        "attack_paths": attack_paths,
        "ai_model": ai_model,
        "is_ai_fallback": is_ai_fallback,
    }


def _derive_preconditions(detector: str, fn: dict | None) -> str:
    fn_label = f"`{fn['name']}()`" if fn else "the target function"
    mapping = {
        "reentrancy-eth": f"Attacker deposits a nonzero balance and invokes {fn_label} from a contract with a malicious `receive()`/`fallback()`.",
        "tx-origin": f"Authorized owner interacts with a malicious phishing contract that forwards a call to {fn_label}.",
        "controlled-delegatecall": f"Unprivileged caller supplies a malicious implementation contract address and calldata to {fn_label}.",
        "unchecked-send": f"Recipient is a contract whose fallback reverts or exceeds 2300 gas when receiving ETH from {fn_label}.",
        "calls-loop": f"At least one recipient address in the loop reverts on ETH transfer, blocking {fn_label} for everyone.",
        "timestamp": f"Block proposer subtly manipulates `block.timestamp` within protocol rules when {fn_label} executes.",
        "missing-zero-check": f"Authorized caller accidentally or maliciously passes `address(0)` into {fn_label}.",
        "suicidal": f"Any external caller invokes {fn_label} to execute `selfdestruct`.",
        "ai-front-running-risk": f"Attacker monitors the public mempool for plaintext answers submitted to {fn_label} and submits a higher-gas transaction first.",
    }
    return mapping.get(detector, f"External caller invokes {fn_label} under the flagged state conditions.")


def _derive_impact(detector: str, severity: str) -> str:
    mapping = {
        "reentrancy-eth": "Complete or partial Ether drain from the contract balance via recursive reentrant withdrawals.",
        "tx-origin": "Unauthorized privilege bypass allowing attackers to execute owner-restricted actions.",
        "controlled-delegatecall": "Arbitrary storage overwrite (e.g., hijacking `owner`) and full contract compromise.",
        "unchecked-send": "Silent transfer failure resulting in inconsistent accounting or lost user funds.",
        "calls-loop": "Permanent Denial of Service (DoS) preventing legitimate users from receiving refunds or payouts.",
        "timestamp": "Predictable or biased lottery/randomness outcome exploitable by block proposers.",
        "missing-zero-check": "Permanent loss of administrative ownership if `owner` is set to `address(0)`.",
        "suicidal": "Irreversible contract destruction and forced Ether transfer.",
        "ai-front-running-risk": "Reward theft via transaction ordering / mempool front-running.",
    }
    return mapping.get(detector, f"{severity}-impact security compromise on contract state or funds.")
