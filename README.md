# Vulnora AI: Smart Contract Security and Risk Analysis Platform

Vulnora AI is a full-stack hybrid **Static Analysis + Fine-Tuned AI** smart contract security platform built for final-year BCA capstone demonstration and portfolio deployment.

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
├── backend/
│   ├── app/
│   │   ├── ai_client/              # External QLoRA client + deterministic AI fallback
│   │   ├── analyzers/
│   │   │   ├── compiler.py         # Honest solc compilation validator
│   │   │   └── slither_runner.py   # Slither CLI runner + static fallback
│   │   ├── api/
│   │   │   ├── auth.py             # /api/auth/*
│   │   │   ├── autofix.py          # /api/autofix/*
│   │   │   ├── dashboard.py        # /api/dashboard/stats & /analytics
│   │   │   ├── scans.py            # /api/scans/*
│   │   │   └── threat_model.py     # /api/threat-model/*
│   │   ├── core/                   # config.py, database.py, security.py, rate_limit.py
│   │   ├── reports/                # Markdown & HTML/PDF report generators
│   │   ├── schemas/                # Pydantic v2 request/response models
│   │   ├── scoring/                # risk_engine.py & knowledge_base.py
│   │   ├── services/
│   │   │   ├── autofix_service.py  # Patch generation, diffing, validation & re-scan
│   │   │   ├── threat_model_service.py # AST/structural parser & attack path synthesis
│   │   │   └── version_service.py  # Contract family normalization & version lineage
│   │   └── main.py                 # FastAPI entrypoint
│   └── tests/
│       └── test_end_to_end.py      # End-to-end MongoDB + FastAPI test suite
├── contracts/                      # Vulnerable, secure, and Foundry PoC contracts
├── evaluation/                     # Precision, Recall, F1 academic benchmark runner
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

---

## Prerequisites & Installation (Pop!_OS Linux)

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git curl mongodb-org
sudo systemctl enable --now mongod
```

Verify Node.js (`v18+`) and `npm`:
```bash
node -v
npm -v
```

### 1. Backend Setup (Terminal 1)
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Install Solidity compiler for Slither & AutoFix compiler verification
solc-select install 0.8.20
solc-select use 0.8.20

cp .env.example .env
```

Start the FastAPI backend:
```bash
uvicorn app.main:app --reload --port 8000
```
- API Base URL: `http://localhost:8000`
- Interactive Swagger Docs: `http://localhost:8000/docs`

### 2. Frontend Setup (Terminal 2)
```bash
cd frontend
npm install
cp .env.example .env
npm run dev
```
- Frontend URL: `http://localhost:5173`

---

## Environment Variables

### Backend (`backend/.env`)
| Variable | Default | Description |
| --- | --- | --- |
| `MONGODB_URI` | `mongodb://localhost:27017` | MongoDB connection URI (local `mongod` or MongoDB Atlas) |
| `DATABASE_NAME` | `vulnora_ai_db` | MongoDB database name |
| `JWT_SECRET` | `change_this_...` | Secret key for signing HS256 JWT tokens |
| `JWT_ALGORITHM` | `HS256` | JWT signing algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | Token expiration window in minutes |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed frontend origins |
| `AI_INFERENCE_URL` | `""` (empty) | Optional OpenAI-compatible Qwen2.5-Coder LoRA inference endpoint; leave empty to use local deterministic fallback |
| `AI_INFERENCE_API_KEY` | `""` (empty) | Optional bearer key for external inference server |
| `AI_MODEL_NAME` | `vulnora-qwen2.5-coder-3b-lora` | Model identifier displayed in scan/patch metadata |

### Frontend (`frontend/.env`)
| Variable | Default | Description |
| --- | --- | --- |
| `VITE_API_URL` | `http://localhost:8000` | Base URL for the FastAPI backend |

---

## Database Schema (MongoDB)

- **`users`**: `{ _id, name, email (unique index), password_hash, created_at }`
- **`scans`**: `{ _id, user_id, filename, contract_family, version_number, parent_scan_id, source_code, engine, ai_model, ai_executive_summary, risk_score, risk_grade, total_findings, severity_counts, findings[], created_at }`
- **`contract_versions`**: `{ _id, user_id, contract_family, version_number, filename, source_code, scan_id, patch_id, parent_version_id, risk_score, risk_grade, total_findings, created_at }`
- **`remediation_patches`**: `{ _id, user_id, scan_id, filename, finding_id, finding_detector, finding_title, finding_severity, finding_source, finding_line_start, finding_line_end, original_code, patched_code, changed_lines[], diff_lines[], root_cause_explanation, fix_explanation, confidence, ai_model, is_ai_fallback, compiler_validation{}, post_patch_analysis{}, decision_status, new_version_id, new_scan_id, created_at, decided_at }`
- **`threat_models`**: `{ _id, user_id, scan_id, filename, summary, entry_points[], privileged_functions[], sensitive_state_variables[], external_calls[], dangerous_operations[], nodes[], edges[], ai_model, is_ai_fallback, created_at }`
- **`attack_paths`**: `{ _id, user_id, threat_model_id, scan_id, title, risk_level, classification, confidence, node_sequence[], code_lines[], preconditions, impact, supporting_evidence, mitigation, linked_finding_ids[], created_at }`

---

## API Reference Summary

| Group | Method & Path | Purpose |
| --- | --- | --- |
| Auth | `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me` | User registration, JWT login, current user profile |
| Scans | `POST /api/scans/upload`, `POST /api/scans/paste`, `GET /api/scans`, `GET /api/scans/{id}`, `DELETE /api/scans/{id}` | Hybrid Slither + AI scan creation & management |
| Review & Reports | `PATCH /api/scans/{id}/findings/{finding_id}`, `POST /api/scans/ask-ai`, `POST /api/scans/compare`, `GET /api/scans/{id}/report` | Finding triage, AI Assistant Q&A, version diff, Markdown/HTML export |
| AI AutoFix | `POST /api/autofix/generate`, `POST /api/autofix/{patch_id}/decision`, `GET /api/autofix/history`, `GET /api/autofix/versions` | Patch generation, compilation/re-scan validation, accept/reject & versioning |
| Threat Modeling | `POST /api/threat-model/generate/{scan_id}`, `GET /api/threat-model/{scan_id}` | Attack surface mapping, SVG graph nodes/edges, classified attack paths |
| Analytics | `GET /api/dashboard/analytics`, `GET /api/dashboard/stats` | Filtered MongoDB aggregations across scans & remediation patches |

---

## Testing & Evaluation Instructions

### 1. End-to-End Backend Integration Tests (Live MongoDB)
Runs authentication, ownership isolation, AutoFix generation/validation/accept/reject/versioning, Threat Model & attack path persistence, and MongoDB aggregation analytics against a temporary `mongod` instance:
```bash
backend/venv/bin/python -m unittest discover -s backend/tests -p "test_*.py" -v
```

### 2. Academic Static-Analysis Benchmark
Evaluates Precision, Recall, F1-Score, and Risk Score drop on `contracts/`:
```bash
backend/venv/bin/python evaluation/run_evaluation.py
```

### 3. Frontend Production Build Check
```bash
npm --prefix frontend run build
```

---

## Demonstration Workflow
1. Open `http://localhost:5173/`, click **Get started**, and create an account.
2. Go to **New AI Scan**, upload [`contracts/vulnerable/VulnerableVault.sol`](contracts/vulnerable/VulnerableVault.sol), and inspect the Risk Score (`67/100`), Monaco line highlights, and findings.
3. Click **Threat Model** in the scan header, click **Generate Threat Model**, and click nodes/attack paths to inspect `reentrancy-eth` vs theoretical entry-point paths alongside highlighted Solidity lines.
4. Click **Fix with AutoFix** on `Reentrancy Vulnerability (ETH Drain)`, review the side-by-side diff, compiler status, and post-patch re-scan (`resolved`), then click **Accept & Save New Version** to create `VulnerableVault_v2.sol` without altering the original scan.
5. Open **Analytics Dashboard** to explore risk trends (`67 → 36`), contract-wise risk delta, remediation resolution rate, and severity/category filters.

---

## Known Limitations
- **Solidity Compiler Dependency:** Live `solc` compilation verification and full Slither AST execution require `solc-select install 0.8.20` on the host; when `solc` artifacts are absent, Vulnora cleanly reports `compiler_unavailable` and uses its deterministic static analyzer rather than faking compilation.
- **Local AI Fallback Mode:** When `AI_INFERENCE_URL` is unset, AutoFix, executive summaries, and threat summaries run deterministic local templates/AST transformations and explicitly tag results with `(local-fallback)` rather than pretending a GPU LLM generated them.
- **Single-File Scope:** Static parsing and compilation currently operate on single-file Solidity contracts without external `@openzeppelin/...` npm import resolution unless flattened.
