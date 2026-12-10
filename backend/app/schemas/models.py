from pydantic import BaseModel, EmailStr, Field
from typing import List, Dict, Optional

class UserRegister(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(..., min_length=6, max_length=72)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=72)

class UserResponse(BaseModel):
    id: str
    name: str
    email: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse

class PasteScanRequest(BaseModel):
    filename: str = Field(default="Contract.sol", min_length=1, max_length=120)
    source_code: str = Field(..., min_length=10, max_length=512000)


class CompareRequest(BaseModel):
    base_filename: str = Field(default="Contract_v1.sol", min_length=1, max_length=120)
    base_code: str = Field(..., min_length=10, max_length=512000)
    target_filename: str = Field(default="Contract_v2.sol", min_length=1, max_length=120)
    target_code: str = Field(..., min_length=10, max_length=512000)

class AiAskRequest(BaseModel):
    scan_id: str
    question: str = Field(..., min_length=3, max_length=1000)

class FindingReviewRequest(BaseModel):
    status: str = Field(..., pattern="^(analyzer_reported|ai_observation|verified|human_reviewed|false_positive)$")

class Finding(BaseModel):
    id: str
    detector: str
    title: str
    source: str  # analyzer_reported | ai_observation | hybrid
    review_status: str = "analyzer_reported"
    slither_impact: str
    vulnora_severity: str
    confidence: str
    ai_confidence: float
    line_start: int
    line_end: int
    description: str
    root_cause: str
    remediation: str
    secure_example: str

class ScanSummary(BaseModel):
    id: str
    filename: str
    engine: str
    ai_model: str
    risk_score: int
    risk_grade: str
    total_findings: int
    severity_counts: Dict[str, int]
    created_at: str

class ScanDetail(ScanSummary):
    source_code: str
    ai_executive_summary: str
    findings: List[Finding]
    version_number: Optional[int] = 1
    parent_scan_id: Optional[str] = None
    contract_family: Optional[str] = None


# ---- Feature 1: AI AutoFix & Contract Versions ----

class AutoFixGenerateRequest(BaseModel):
    scan_id: str
    finding_id: str


class AutoFixDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(accepted|rejected)$")


class CompilerValidationResult(BaseModel):
    compiled: bool
    status: str  # compiled | compile_failed | compiler_unavailable
    compiler_version: Optional[str] = None
    errors: List[str] = []
    warnings: List[str] = []
    message: str


class PostPatchAnalysisResult(BaseModel):
    executed: bool
    engine: str
    risk_score: int
    risk_grade: str
    total_findings: int
    original_finding_status: str  # resolved | partially_resolved | unresolved | validation_failed
    remaining_matching_findings: int
    newly_introduced_findings: List[Dict] = []
    summary: str


class DiffLine(BaseModel):
    type: str  # context | added | removed
    original_line: Optional[int] = None
    patched_line: Optional[int] = None
    content: str


class RemediationPatchResponse(BaseModel):
    id: str
    scan_id: str
    filename: str
    finding_id: str
    finding_detector: str
    finding_title: str
    finding_severity: str
    finding_source: str
    finding_line_start: int
    finding_line_end: int
    original_code: str
    patched_code: str
    changed_lines: List[int] = []
    diff_lines: List[DiffLine] = []
    root_cause_explanation: str
    fix_explanation: str
    confidence: float
    ai_model: str
    is_ai_fallback: bool
    compiler_validation: CompilerValidationResult
    post_patch_analysis: PostPatchAnalysisResult
    decision_status: str  # pending | accepted | rejected
    new_version_id: Optional[str] = None
    new_scan_id: Optional[str] = None
    created_at: str
    decided_at: Optional[str] = None


class ContractVersionResponse(BaseModel):
    id: str
    contract_family: str
    version_number: int
    filename: str
    scan_id: Optional[str] = None
    patch_id: Optional[str] = None
    parent_version_id: Optional[str] = None
    risk_score: int
    risk_grade: str
    total_findings: int
    created_at: str


# ---- Feature 2: Threat Modeling & Attack Path Visualization ----

class ThreatNode(BaseModel):
    id: str
    label: str
    node_type: str  # actor | entry_point | access_control | external_call | state_var | finding
    line_start: int = 1
    line_end: int = 1
    visibility: Optional[str] = None
    risk_level: str = "Info"
    details: str = ""


class ThreatEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    edge_type: str = "flow"


class AttackPathResponse(BaseModel):
    id: str
    threat_model_id: str
    scan_id: str
    title: str
    risk_level: str  # Critical | High | Medium | Low
    classification: str  # confirmed_finding_backed | ai_observation | theoretical_attack_path
    confidence: float
    node_sequence: List[str]
    code_lines: List[int]
    preconditions: str
    impact: str
    supporting_evidence: str
    mitigation: str
    linked_finding_ids: List[str] = []
    created_at: str


class ThreatModelResponse(BaseModel):
    id: str
    scan_id: str
    filename: str
    summary: str
    entry_points: List[Dict]
    privileged_functions: List[Dict]
    sensitive_state_variables: List[Dict]
    external_calls: List[Dict]
    dangerous_operations: List[Dict]
    nodes: List[ThreatNode]
    edges: List[ThreatEdge]
    attack_paths: List[AttackPathResponse]
    ai_model: str
    is_ai_fallback: bool
    created_at: str
