# Vulnora AI: Smart Contract Security and Risk Analysis Platform

Vulnora AI is a full-stack **MERN (MongoDB, Express.js, React, Node.js)** hybrid **Static Analysis + Fine-Tuned AI** smart contract security platform built for final-year BCA capstone demonstration and portfolio deployment.

---

## Implemented Features

### Core Security Platform
- **Hybrid Security Engine:** Combines deterministic **Slither** static analysis (with built-in pattern fallback when `slither`/`solc` binaries are unavailable) with an AI reasoning layer (`Qwen2.5-Coder-3B-Instruct` QLoRA fine-tuning pipeline + local deterministic fallback).
- **Strict Finding Provenance:** Separates `analyzer_reported`, `ai_observation`, `verified`, `human_reviewed`, and `false_positive` findings so AI observations never silently masquerade as confirmed vulnerabilities.
- **Transparent Risk Scoring (0–100):** Deduplicates findings across `(detector, line_start)` and weights severity, confidence, and provenance (`ai_observation` carries `0.5x` weight).
- **Interactive Monaco Code Viewer:** Severity-highlighted Solidity lines with click-to-jump navigation from findings, threat nodes, and attack paths.
- **Vulnora AI Security Assistant:** Context-aware Q&A panel on every scan detail page.
- **Contract Version Comparison & Exportable Reports:** Side-by-side v1 vs v2 diffing and Markdown (`.md`) / print-ready HTML/PDF exports.

### Feature 1: AI AutoFix & Secure Code Remediation
- **Targeted Patch Generation (`POST /api/autofix/generate`):** Analyzes a selected vulnerability and its enclosing Solidity function/contract context to generate a secure code patch, root-cause explanation, and fix explanation.
- **Side-by-Side & Unified Diff Viewer:** Highlights added, modified, and removed Solidity lines.
- **Honest Compiler Validation:** Validates patched Solidity via `solc` when compiler artifacts are installed, and explicitly reports `compiled`, `compile_failed`, or `compiler_unavailable`, never fabricating compiler verification.
- **Post-Patch Security Re-Scan:** Re-runs static analysis on the patched source and reports `resolved`, `partially_resolved`, `unresolved`, or `validation_failed` along with post-patch risk score delta.
- **Non-Destructive Versioning (`POST /api/autofix/{patch_id}/decision`):** Rejecting a patch records the decision without modifying any contract; accepting a patch preserves the original scan untouched and creates a new version (`v2`, `v3`, ...) in `contract_versions` and `scans`.
- **Remediation History:** Filterable audit trail of pending, accepted, and rejected patches plus contract version lineage.

### Feature 2: Threat Modeling & Attack Path Visualization
- **Structural Attack Surface Analysis (`POST /api/threat-model/generate/{scan_id}`):** Extracts external/public entry points, privileged functions, access-control guards (`onlyOwner`, `msg.sender`, `tx.origin`), sensitive state variables, external calls, and dangerous operations.
- **Interactive Attack Path Graph:** Directed multi-column SVG graph (`Actors → Access Controls → Entry Points → External/Ops → State Vars → Findings`) with node inspection and click-to-jump Solidity line highlighting in Monaco.
- **Evidence-Separated Attack Paths:** Distinguishes `confirmed_finding_backed` paths, `ai_observation` paths, and `theoretical_attack_path` scenarios, with preconditions, potential impact, supporting evidence, and mitigations.

### Feature 3: Advanced Security Analytics Dashboard
- **MongoDB Aggregation Analytics (`GET /api/dashboard/analytics`):** Computes real-time statistics from `scans` and `remediation_patches` scoped strictly to the authenticated user:
  - Total contracts analyzed, total scans, average risk score, and fixed vs unresolved counts
  - Severity breakdown, category distribution, and most frequent vulnerability types
  - Risk score trends across scans and daily scan activity trends
  - Contract-wise security comparison (`first_risk_score → latest_risk_score`, delta, open findings, accepted patches)
  - False-positive & human-reviewed triage stats, remediation acceptance/resolution rates, and analyzer-reported vs AI-observation counts
- **Interactive Filtering & Drill-Down:** Filter by date range, severity, contract family, and vulnerability category, and click chart points, top vulnerabilities, or contract rows to navigate directly to the corresponding scan, AutoFix patch, or threat model.

---

## Project Structure

```text
Vulnora/
├── ai_training/                    # Dataset prep & QLoRA fine-tuning scripts
├── backend/                        # Node.js + Express + MongoDB API
│   ├── src/
│   │   ├── aiClient/               # External QLoRA client + deterministic AI fallback
│   │   ├── analyzers/
│   │   │   ├── compiler.js         # Honest solc compilation validator
│   │   │   └── slitherRunner.js    # Slither CLI runner + static fallback
│   │   ├── config/                 # env.js configuration loader
│   │   ├── db/                     # mongo.js MongoDB client & indexes
│   │   ├── middleware/             # auth.js (JWT/bcrypt), rateLimit.js, securityHeaders.js
│   │   ├── reports/                # Markdown & HTML/PDF report generators
│   │   ├── routes/
│   │   │   ├── auth.js             # /api/auth/*
│   │   │   ├── autofix.js          # /api/autofix/*
│   │   │   ├── dashboard.js        # /api/dashboard/stats & /analytics
│   │   │   ├── scans.js            # /api/scans/*
│   │   │   └── threatModel.js      # /api/threat-model/*
│   │   ├── scoring/                # riskEngine.js & knowledgeBase.js
│   │   ├── services/
│   │   │   ├── autofixService.js   # Patch generation, diffing, validation & re-scan
│   │   │   ├── scanPipeline.js     # Hybrid scan execution & persistence
│   │   │   ├── threatModelService.js # AST/structural parser & attack path synthesis
│   │   │   └── versionService.js   # Contract family normalization & version lineage
│   │   ├── utils/                  # errors.js (Zod validation & HttpError)
│   │   ├── app.js                  # Express app configuration
│   │   └── server.js               # Node.js HTTP server entrypoint
│   └── tests/
│       └── endToEnd.test.js        # End-to-end MongoDB + Express test suite
├── contracts/                      # Vulnerable, secure, and Foundry PoC contracts
├── evaluation/                     # Precision, Recall, F1 academic benchmark runner (Node.js)
└── frontend/
    └── src/
        ├── components/             # AttackGraph, AuthLayout, CodeViewer, DiffViewer, RiskBadge
        ├── context/                # AuthContext
        ├── layouts/                # MainLayout (responsive desktop sidebar + mobile drawer)
        ├── pages/                  # Landing, Login, Register, Dashboard, UploadScan,
        │                           # ScanDetail, AutoFixWorkspace, ThreatModelWorkspace,
        │                           # VersionCompare, History
        └── services/               # Axios API client with JWT interceptor
```
