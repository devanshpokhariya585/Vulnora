KNOWLEDGE_BASE = {
    "reentrancy-eth": {
        "title": "Reentrancy Vulnerability (ETH Drain)",
        "vulnora_severity": "Critical",
        "root_cause": (
            "The contract transfers Ether to an external address before updating its internal balance state. "
            "A malicious receiving contract can invoke this function recursively inside its fallback/receive "
            "handler before balances[msg.sender] is set to 0."
        ),
        "remediation": (
            "Follow the Checks-Effects-Interactions pattern: update state variables before external calls, "
            "and protect the function with OpenZeppelin ReentrancyGuard (nonReentrant)."
        ),
        "secure_example": (
            "function withdraw() external nonReentrant {\n"
            "    uint256 bal = balances[msg.sender];\n"
            "    require(bal > 0, 'No balance');\n"
            "    balances[msg.sender] = 0; // Effect before interaction\n"
            "    (bool ok, ) = msg.sender.call{value: bal}('');\n"
            "    require(ok, 'Transfer failed');\n"
            "}"
        ),
    },
    "reentrancy-no-eth": {
        "title": "Reentrancy Vulnerability (State Manipulation)",
        "vulnora_severity": "High",
        "root_cause": "State variables are updated after an external contract call, permitting reentrant state corruption.",
        "remediation": "Apply Checks-Effects-Interactions and add a nonReentrant modifier.",
        "secure_example": "balances[msg.sender] = 0; // Update state before external call",
    },
    "tx-origin": {
        "title": "Unsafe tx.origin Authentication",
        "vulnora_severity": "High",
        "root_cause": (
            "tx.origin returns the original externally owned wallet that initiated the transaction chain. "
            "If the owner interacts with a malicious phishing contract, that contract can forward a call "
            "to this function and bypass authentication."
        ),
        "remediation": "Replace tx.origin with msg.sender for all authorization checks.",
        "secure_example": "require(msg.sender == owner, 'Not authorized');",
    },
    "controlled-delegatecall": {
        "title": "Controlled Delegatecall",
        "vulnora_severity": "Critical",
        "root_cause": (
            "delegatecall executes code from a target contract inside the caller's storage context. "
            "When target is user-controlled, an attacker can overwrite critical storage slots like owner."
        ),
        "remediation": "Restrict delegatecall strictly to trusted, immutable implementation addresses with matching storage layouts.",
        "secure_example": "address public immutable trustedImplementation;\n// Never accept arbitrary target addresses",
    },
    "arbitrary-send-eth": {
        "title": "Unprotected / Arbitrary ETH Transfer",
        "vulnora_severity": "Critical",
        "root_cause": "An external or public function sends Ether to a caller-controlled destination without proper access control.",
        "remediation": "Restrict fund transfers with onlyOwner or verify the caller's recorded balance.",
        "secure_example": "function withdrawAll() external onlyOwner { payable(owner).transfer(address(this).balance); }",
    },
    "suicidal": {
        "title": "Unprotected Selfdestruct",
        "vulnora_severity": "Critical",
        "root_cause": "Anyone can invoke selfdestruct, permanently disabling the contract and draining its balance.",
        "remediation": "Remove selfdestruct (deprecated in EIP-6780) or guard it behind multi-sig governance.",
        "secure_example": "// Prefer OpenZeppelin Pausable instead of selfdestruct",
    },
    "unchecked-lowlevel": {
        "title": "Unchecked Low-Level Call",
        "vulnora_severity": "High",
        "root_cause": "Low-level calls return false instead of reverting on failure. Ignoring the boolean return causes silent failures.",
        "remediation": "Always capture the boolean return value and enforce it with require().",
        "secure_example": "(bool ok, ) = target.call{value: amount}('');\nrequire(ok, 'External call failed');",
    },
    "unchecked-send": {
        "title": "Unchecked send() Return Value",
        "vulnora_severity": "Medium",
        "root_cause": "The boolean result of .send() is ignored, allowing failed Ether transfers to continue silently.",
        "remediation": "Use .call{value: amount}('') and check the boolean return value.",
        "secure_example": "(bool ok, ) = payable(to).call{value: amount}('');\nrequire(ok, 'Transfer failed');",
    },
    "calls-loop": {
        "title": "Denial of Service (External Call in Loop)",
        "vulnora_severity": "Medium",
        "root_cause": "Sending ETH or calling external contracts inside a loop allows one reverting recipient to block all users.",
        "remediation": "Use the Pull-over-Push pattern so each user withdraws their own balance independently.",
        "secure_example": "pendingWithdrawals[user] += amount; // User calls withdraw()",
    },
    "timestamp": {
        "title": "Block Timestamp Dependence",
        "vulnora_severity": "Medium",
        "root_cause": "block.timestamp can be slightly manipulated by block proposers and should not be used for randomness or strict timing.",
        "remediation": "Use Chainlink VRF for randomness and restrict timestamps to coarse time windows.",
        "secure_example": "// Avoid block.timestamp % N; use verifiable randomness (VRF)",
    },
    "missing-zero-check": {
        "title": "Missing Zero-Address Validation",
        "vulnora_severity": "Low",
        "root_cause": "Updating an address state variable without checking against address(0) can permanently lock contract ownership.",
        "remediation": "Add require(newAddress != address(0), 'Zero address'); before assignment.",
        "secure_example": "require(newOwner != address(0), 'Zero address');\nowner = newOwner;",
    },
    "uninitialized-storage": {
        "title": "Uninitialized Storage Pointer",
        "vulnora_severity": "High",
        "root_cause": "A local storage struct or array without an initializer points to storage slot 0 and overwrites critical variables.",
        "remediation": "Declare temporary structs with memory and compile with Solidity >=0.8.0.",
        "secure_example": "User memory tempUser = User(msg.sender);",
    },
    "solc-version": {
        "title": "Outdated Solidity Compiler Version",
        "vulnora_severity": "Informational",
        "root_cause": "Solidity versions prior to 0.8.0 do not perform automatic integer overflow/underflow checks.",
        "remediation": "Upgrade to a fixed Solidity 0.8.x version (e.g., pragma solidity 0.8.20;).",
        "secure_example": "pragma solidity 0.8.20;",
    },
    "ai-front-running-risk": {
        "title": "Potential Front-Running Exposure (AI Observation)",
        "vulnora_severity": "Medium",
        "root_cause": "Transaction-order-dependent logic (such as plaintext secret/answer submission or unguarded reward claims) can be observed in the public mempool and front-run with higher gas.",
        "remediation": "Implement a Commit-Reveal scheme so users submit a hash first and reveal the answer in a later block.",
        "secure_example": "mapping(address => bytes32) public commits;\n// Phase 1: commit(keccak256(abi.encodePacked(answer, salt)))",
    },
}

DEFAULT_ENTRY = {
    "title": "Static Analysis Finding",
    "vulnora_severity": "Medium",
    "root_cause": "The analyzer identified a potentially unsafe Solidity coding pattern.",
    "remediation": "Inspect the flagged code lines and apply secure Solidity design patterns.",
    "secure_example": "// Verify access control, state ordering, and input bounds.",
}

def get_knowledge_entry(detector: str, slither_impact: str) -> dict:
    if detector in KNOWLEDGE_BASE:
        return KNOWLEDGE_BASE[detector]
    severity_map = {
        "High": "High",
        "Medium": "Medium",
        "Low": "Low",
        "Informational": "Informational",
        "Optimization": "Informational",
    }
    entry = DEFAULT_ENTRY.copy()
    entry["title"] = detector.replace("-", " ").title()
    entry["vulnora_severity"] = severity_map.get(slither_impact, "Medium")
    return entry
