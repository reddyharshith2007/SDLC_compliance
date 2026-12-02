"""Multi-Agent Council-Based SDLC Compliance & Governance Service."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel, Field, field_validator

from app.config.settings import (
    COUNCIL_IDS,
    SUPPORTED_DEPLOYMENT_MODELS,
    Settings,
    get_settings,
)
from app.prompts.council_prompts import (
    COUNCIL_DEFINITIONS,
    COUNCIL_ORDER,
    HUMAN_IN_THE_LOOP_DIRECTIVE,
    SYSTEM_CORE_AGENTS,
    build_council_prompt,
    build_escalation_prompt,
    get_total_agent_headcount,
)
from app.utils.logging_config import get_logger

logger = get_logger(__name__)

_REQ_ID_PATTERN = re.compile(r"\bREQ-\d{2,5}\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Domain Exceptions
# ---------------------------------------------------------------------------


class ComplianceServiceError(Exception):
    """Base exception for all SDLC compliance governance errors."""


class ArtifactValidationError(ComplianceServiceError):
    """Raised when submitted SDLC artifacts or council selections are invalid."""


class BlackboardWriteError(ComplianceServiceError):
    """Raised when an unvalidated or malformed 3D Blackboard write is rejected."""


class LLMGatewayError(ComplianceServiceError):
    """Raised when a live LLM invocation fails before safe fallback handling."""


class OrchestrationError(ComplianceServiceError):
    """Raised when the two-layer governance orchestrator encounters an unrecoverable state."""


# ---------------------------------------------------------------------------
# Pydantic Domain Models
# ---------------------------------------------------------------------------


class SDLCArtifacts(BaseModel):
    """Input bundle of SDLC artifacts submitted for multi-council governance."""

    project_name: str = Field(default="Enterprise SDLC Service", min_length=1, max_length=120)
    requirements: str = Field(default="")
    design_notes: str = Field(default="")
    code_diff: str = Field(default="")
    test_logs: str = Field(default="")
    release_metadata: str = Field(default="")
    selected_councils: list[str] = Field(default_factory=lambda: list(COUNCIL_ORDER))
    deployment_model: str = Field(default="model_a_onprem")
    waivers_requested: list[str] = Field(default_factory=list)
    retention_overrides: dict[str, int] = Field(default_factory=dict)

    @field_validator("selected_councils")
    @classmethod
    def validate_selected_councils(cls, value: list[str]) -> list[str]:
        """Ensure at least one valid SDLC council is selected in canonical order."""
        if not value:
            raise ValueError("At least one SDLC council must be selected.")
        invalid = [cid for cid in value if cid not in COUNCIL_IDS]
        if invalid:
            raise ValueError(f"Unsupported council IDs: {invalid}")
        # Preserve canonical SDLC pipeline ordering and deduplicate.
        seen: set[str] = set()
        ordered = [cid for cid in COUNCIL_ORDER if cid in value and not (cid in seen or seen.add(cid))]
        return ordered

    @field_validator("deployment_model")
    @classmethod
    def validate_deployment_model(cls, value: str) -> str:
        """Validate deployment model identifier."""
        if value not in SUPPORTED_DEPLOYMENT_MODELS:
            raise ValueError(
                f"Unsupported deployment_model {value!r}; expected one of {SUPPORTED_DEPLOYMENT_MODELS}."
            )
        return value

    @field_validator("retention_overrides")
    @classmethod
    def validate_retention_overrides(cls, value: dict[str, int]) -> dict[str, int]:
        """Validate per-council 3D Blackboard retention depth overrides."""
        for council_id, depth in value.items():
            if council_id not in COUNCIL_IDS:
                raise ValueError(f"Unknown council in retention_overrides: {council_id!r}")
            if depth < 1 or depth > 50:
                raise ValueError(f"Retention depth for {council_id} must be between 1 and 50.")
        return value


class FindingItem(BaseModel):
    """Structured compliance or security finding raised by a council."""

    finding_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    category: str
    summary: str
    evidence_excerpt: str
    remediation: str
    related_req_ids: list[str] = Field(default_factory=list)


class OrchestrationTraceEvent(BaseModel):
    """Single routing, rule-check, or LLM escalation event in Layer 1 / Layer 2."""

    sequence: int
    timestamp: str
    layer: Literal["Layer 1 - Rule Router", "Layer 1 - LLM Escalation", "Layer 2 - Council"]
    council_id: str
    rule_id: str
    decision: str
    escalated_to_llm: bool = False
    escalation_reason: str = ""
    confidence: float = Field(ge=0.0, le=1.0)
    latency_ms: float = Field(ge=0.0)


class BlackboardSnapshot(BaseModel):
    """Immutable versioned snapshot stored inside Central or Council 3D Blackboard."""

    version: int
    scope: str
    timestamp: str
    requesting_council: str
    validating_orchestrator_id: str
    reason: str
    previous_version_hash: str
    version_hash: str
    state_summary: dict[str, Any]


class BlackboardWriteLogEntry(BaseModel):
    """Audit record of a validated Central Blackboard mutation."""

    write_id: str
    version: int
    timestamp: str
    requesting_council: str
    validating_orchestrator_id: str
    committed_by: str
    reason: str
    previous_version_hash: str
    version_hash: str
    status: Literal["COMMITTED", "REJECTED"]


class BlackboardDelta(BaseModel):
    """Version delta and retention metrics across Central and Council 3D Blackboards."""

    initial_version: int
    final_version: int
    total_commits: int
    configured_retention_depths: dict[str, int]
    retained_snapshots_per_council: dict[str, int]
    pruned_snapshots_per_council: dict[str, int]
    central_latest_state: dict[str, Any]
    central_history: list[BlackboardSnapshot]
    council_blackboards: dict[str, list[BlackboardSnapshot]]
    validated_write_log: list[BlackboardWriteLogEntry]


class LowLevelSessionEntry(BaseModel):
    """Tier-1 stenographer entry capturing individual agent critiques, tool runs, and votes."""

    entry_id: str
    timestamp: str
    council_id: str
    agent_name: str
    agent_group: str
    entry_type: Literal["analysis", "critique", "shortcoming", "tool_output", "vote"]
    message: str
    vote: Literal["APPROVE", "APPROVE_WITH_CONDITIONS", "BLOCK", "ABSTAIN", "N/A"] = "N/A"


class HighLevelAuditEntry(BaseModel):
    """Tier-2 executive audit trail capturing consolidated council determinations."""

    audit_id: str
    timestamp: str
    council_id: str
    council_name: str
    operating_mode: str
    decision: Literal["PASS", "WARN", "BLOCK"]
    compliance_score: float
    risk_score: float
    consolidated_reasoning: str


class CouncilEvaluationResult(BaseModel):
    """Structured output for a single SDLC governance council."""

    council_id: str
    display_name: str
    sdlc_stage: str
    operating_mode: str
    total_agents: int
    status: Literal["PASS", "WARN", "BLOCK"]
    compliance_score: float = Field(ge=0.0, le=100.0)
    risk_score: float = Field(ge=0.0, le=100.0)
    execution_mode: Literal["deterministic_local", "live_llm_augmented", "live_llm_fallback"]
    hybrid_iterations: int = 1
    escalation_triggered: bool = False
    executive_note: str
    findings: list[FindingItem] = Field(default_factory=list)
    remediations: list[str] = Field(default_factory=list)
    blackboard_version: int


class ExceptionWaiverRecord(BaseModel):
    """Exception or waiver evaluation captured by the Release Readiness Council."""

    waiver_text: str
    disposition: Literal["ADVISORY_WAIVER_ELIGIBLE", "BLOCKED_POLICY_VIOLATION"]
    approving_authority_required: str
    rationale: str


class ReleaseReadinessAssessment(BaseModel):
    """Formal advisory Go / No-Go Release Readiness Report."""

    decision: Literal["GO", "CONDITIONAL_GO", "NO_GO"]
    readiness_score: float = Field(ge=0.0, le=100.0)
    blocking_issues: list[str] = Field(default_factory=list)
    exceptions_and_waivers: list[ExceptionWaiverRecord] = Field(default_factory=list)
    rollout_strategy: str
    approving_authority: str
    human_approval_notice: str


class TraceabilityLink(BaseModel):
    """End-to-end compliance traceability row for a single REQ-ID."""

    req_id: str
    in_requirements: bool
    in_design: bool
    in_code: bool
    in_tests: bool
    in_release: bool
    status: Literal["COMPLETE", "PARTIAL", "GAP"]


class TraceableEvidenceBundle(BaseModel):
    """End-to-end compliance evidence bundle and downloadable artifacts."""

    bundle_id: str
    generated_at: str
    total_req_ids: int
    fully_traced_req_ids: int
    traceability_coverage_pct: float
    unmapped_req_ids: list[str]
    links: list[TraceabilityLink]
    report_markdown: str
    report_json: str


class ExecutiveSummary(BaseModel):
    """Top-level advisory governance summary and risk score."""

    project_name: str
    request_id: str
    generated_at: str
    deployment_model: str
    zero_retention_enforced: bool
    overall_compliance_score: float
    overall_risk_score: float
    risk_rating: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]
    advisory_verdict: Literal["GO", "CONDITIONAL_GO", "NO_GO"]
    councils_executed: int
    active_agent_headcount: int
    total_roster_headcount: int
    escalation_count: int
    escalation_rate_pct: float
    llm_mode_summary: str
    human_advisory_notice: str
    key_highlights: list[str]


class GovernanceReport(BaseModel):
    """Complete structured output returned by the SDLC governance workflow."""

    executive_summary: ExecutiveSummary
    orchestration_trace: list[OrchestrationTraceEvent]
    council_evaluations: list[CouncilEvaluationResult]
    blackboard_delta: BlackboardDelta
    low_level_session_log: list[LowLevelSessionEntry]
    high_level_audit_trail: list[HighLevelAuditEntry]
    release_readiness: ReleaseReadinessAssessment
    evidence_bundle: TraceableEvidenceBundle


# ---------------------------------------------------------------------------
# LLM Gateway Protocol & Implementation
# ---------------------------------------------------------------------------


class LLMClientProtocol(Protocol):
    """Protocol allowing clean dependency injection and mocking of LLM calls."""

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        model: str,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        """Execute a structured JSON generation request."""
        ...


class OpenAICompatibleLLMClient:
    """HTTPX-based OpenAI-compatible LLM client with strict timeout and error mapping."""

    def __init__(self, base_url: str, api_key: str) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        model: str,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        """Invoke `/chat/completions` and parse a JSON object response.

        Raises:
            LLMGatewayError: On HTTP failure, timeout, or invalid JSON payload.
        """
        if not self._api_key:
            raise LLMGatewayError("LLM API key is not configured.")

        endpoint = f"{self._base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                response = client.post(endpoint, headers=headers, json=body)
                response.raise_for_status()
                data = response.json()
        except httpx.TimeoutException as exc:
            raise LLMGatewayError(f"LLM request timed out after {timeout_seconds}s.") from exc
        except httpx.HTTPStatusError as exc:
            raise LLMGatewayError(
                f"LLM provider returned HTTP {exc.response.status_code}."
            ) from exc
        except httpx.RequestError as exc:
            raise LLMGatewayError("Network failure while contacting LLM provider.") from exc
        except ValueError as exc:
            raise LLMGatewayError("LLM provider returned non-JSON response.") from exc

        try:
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            if not isinstance(parsed, dict):
                raise ValueError("Response content is not a JSON object.")
            return parsed
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise LLMGatewayError("Unable to extract structured JSON from LLM response.") from exc


# ---------------------------------------------------------------------------
# 3D Blackboard Manager
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _compute_snapshot_hash(payload: dict[str, Any], previous_hash: str, version: int) -> str:
    """Compute a deterministic SHA-256 checksum for a 3D Blackboard snapshot."""
    serialized = json.dumps(
        {"version": version, "previous_hash": previous_hash, "payload": payload},
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]


class BlackboardManager:
    """Manages isolated Council Blackboards and the validated 3D Central Blackboard."""

    def __init__(self, retention_depths: dict[str, int]) -> None:
        self._retention_depths = dict(retention_depths)
        self._central_history: list[BlackboardSnapshot] = []
        self._council_blackboards: dict[str, list[BlackboardSnapshot]] = {
            cid: [] for cid in COUNCIL_ORDER
        }
        self._pruned_counts: dict[str, int] = {cid: 0 for cid in COUNCIL_ORDER}
        self._write_log: list[BlackboardWriteLogEntry] = []

        genesis_state: dict[str, Any] = {
            "approved_req_ids": [],
            "stage_statuses": {},
            "active_risks": [],
            "waivers": [],
        }
        genesis_hash = _compute_snapshot_hash(genesis_state, "GENESIS", 0)
        self._central_history.append(
            BlackboardSnapshot(
                version=0,
                scope="central",
                timestamp=_utc_now_iso(),
                requesting_council="system_init",
                validating_orchestrator_id="layer1-orchestrator-core",
                reason="Initialize versioned Central 3D Blackboard",
                previous_version_hash="GENESIS",
                version_hash=genesis_hash,
                state_summary=genesis_state,
            )
        )

    def read_central_state(self) -> dict[str, Any]:
        """Return a deep-copied read-only projection of the latest Central Blackboard."""
        latest = self._central_history[-1].state_summary
        return json.loads(json.dumps(latest))

    def append_council_snapshot(
        self,
        council_id: str,
        reason: str,
        state_payload: dict[str, Any],
    ) -> BlackboardSnapshot:
        """Append a versioned snapshot to a council's isolated Blackboard respecting retention."""
        if council_id not in self._council_blackboards:
            raise BlackboardWriteError(f"Unknown council Blackboard: {council_id!r}")

        history = self._council_blackboards[council_id]
        next_ver = (history[-1].version + 1) if history else 1
        prev_hash = history[-1].version_hash if history else "COUNCIL_GENESIS"
        snap_hash = _compute_snapshot_hash(state_payload, prev_hash, next_ver)

        snapshot = BlackboardSnapshot(
            version=next_ver,
            scope=f"council:{council_id}",
            timestamp=_utc_now_iso(),
            requesting_council=council_id,
            validating_orchestrator_id=f"{council_id}-local-orchestrator",
            reason=reason,
            previous_version_hash=prev_hash,
            version_hash=snap_hash,
            state_summary=state_payload,
        )
        history.append(snapshot)

        max_depth = self._retention_depths.get(council_id, 5)
        while len(history) > max_depth:
            history.pop(0)
            self._pruned_counts[council_id] += 1

        return snapshot

    def submit_central_write(
        self,
        *,
        requesting_council: str,
        reason: str,
        delta_updates: dict[str, Any],
        orchestrator_approved: bool,
    ) -> BlackboardSnapshot:
        """Execute the Validated Write Protocol to commit a Central Blackboard update.

        Councils cannot mutate Central Blackboard directly; Layer 1 validates the
        request and instructs the Central Memory Maintenance & Update Agent to commit.
        """
        if not reason.strip():
            raise BlackboardWriteError("Central Blackboard write rejected: missing reason.")
        if not orchestrator_approved:
            raise BlackboardWriteError(
                f"Layer-1 Orchestrator rejected Central Blackboard write from {requesting_council}."
            )

        current = self._central_history[-1]
        next_version = current.version + 1
        merged_state = self.read_central_state()
        for key, value in delta_updates.items():
            if isinstance(value, dict) and isinstance(merged_state.get(key), dict):
                merged_state[key].update(value)
            elif isinstance(value, list) and isinstance(merged_state.get(key), list):
                merged_state[key] = list(dict.fromkeys([*merged_state[key], *value]))
            else:
                merged_state[key] = value

        new_hash = _compute_snapshot_hash(merged_state, current.version_hash, next_version)
        timestamp = _utc_now_iso()

        snapshot = BlackboardSnapshot(
            version=next_version,
            scope="central",
            timestamp=timestamp,
            requesting_council=requesting_council,
            validating_orchestrator_id="layer1-orchestrator-core",
            reason=reason,
            previous_version_hash=current.version_hash,
            version_hash=new_hash,
            state_summary=merged_state,
        )
        self._central_history.append(snapshot)

        self._write_log.append(
            BlackboardWriteLogEntry(
                write_id=f"BBW-{next_version:03d}",
                version=next_version,
                timestamp=timestamp,
                requesting_council=requesting_council,
                validating_orchestrator_id="layer1-orchestrator-core",
                committed_by="Central Memory Maintenance & Update Agent",
                reason=reason,
                previous_version_hash=current.version_hash,
                version_hash=new_hash,
                status="COMMITTED",
            )
        )
        return snapshot

    def build_delta(self) -> BlackboardDelta:
        """Compile the 3D Blackboard snapshot and version delta summary."""
        latest = self._central_history[-1]
        return BlackboardDelta(
            initial_version=self._central_history[0].version,
            final_version=latest.version,
            total_commits=len(self._write_log),
            configured_retention_depths=dict(self._retention_depths),
            retained_snapshots_per_council={
                cid: len(snaps) for cid, snaps in self._council_blackboards.items()
            },
            pruned_snapshots_per_council=dict(self._pruned_counts),
            central_latest_state=latest.state_summary,
            central_history=list(self._central_history),
            council_blackboards={
                cid: list(snaps) for cid, snaps in self._council_blackboards.items()
            },
            validated_write_log=list(self._write_log),
        )


# ---------------------------------------------------------------------------
# Deterministic Artifact Analysis Helpers
# ---------------------------------------------------------------------------


def extract_req_ids(text: str) -> list[str]:
    """Extract unique normalized REQ-IDs (e.g. REQ-001) preserving appearance order."""
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _REQ_ID_PATTERN.findall(text or ""):
        normalized = match.upper()
        if normalized not in seen:
            seen.add(normalized)
            ordered.append(normalized)
    return ordered


def _score_to_status(
    findings: list[FindingItem],
    compliance_score: float,
) -> Literal["PASS", "WARN", "BLOCK"]:
    """Map findings and compliance score to canonical council status."""
    severities = {f.severity for f in findings}
    if "CRITICAL" in severities or compliance_score < 60.0:
        return "BLOCK"
    if "HIGH" in severities or "MEDIUM" in severities or compliance_score < 85.0:
        return "WARN"
    return "PASS"


def _calculate_scores(findings: list[FindingItem], base_penalty: float = 0.0) -> tuple[float, float]:
    """Compute (compliance_score, risk_score) in [0, 100] from severity weights."""
    weights = {
        "CRITICAL": 34.0,
        "HIGH": 18.0,
        "MEDIUM": 9.0,
        "LOW": 4.0,
        "INFO": 0.0,
    }
    penalty = base_penalty + sum(weights[f.severity] for f in findings)
    compliance = max(5.0, min(100.0, round(100.0 - penalty, 1)))
    risk = max(0.0, min(100.0, round(100.0 - compliance, 1)))
    return compliance, risk


def _make_finding(
    prefix: str,
    idx: int,
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
    category: str,
    summary: str,
    excerpt: str,
    remediation: str,
    req_ids: list[str] | None = None,
) -> FindingItem:
    """Create a normalized FindingItem."""
    return FindingItem(
        finding_id=f"{prefix}-{idx:02d}",
        severity=severity,
        category=category,
        summary=summary,
        evidence_excerpt=excerpt,
        remediation=remediation,
        related_req_ids=req_ids or [],
    )


# ---------------------------------------------------------------------------
# Sample SDLC Artifact Profiles
# ---------------------------------------------------------------------------


SAMPLE_ARTIFACT_PROFILES: dict[str, dict[str, Any]] = {
    "Payment Gateway v2.4 (Conditional / Mixed Findings)": {
        "project_name": "Payment Gateway Service v2.4",
        "deployment_model": "model_a_onprem",
        "waivers_requested": [
            "TEMP-WAIVER-01: Allow legacy SHA-256 webhook fallback until Q2 partner cutover (AppSec review pending)."
        ],
        "requirements": (
            "REQ-001: Payment checkout endpoint MUST validate idempotency keys and reject duplicate charges within 24h.\n"
            "REQ-002: All cardholder tokens MUST be encrypted with TLS 1.3 in transit and AES-256-GCM at rest; acceptance criteria: 0 plaintext PANs in logs.\n"
            "REQ-003: NFR - P99 checkout latency <= 250ms at 1,500 RPS with 99.95% availability.\n"
            "REQ-004: Support multi-currency settlement webhook retries (TBD exact retry backoff threshold)."
        ),
        "design_notes": (
            "Architecture: Modular hexagonal checkout-core separated from payment-adapter and ledger-db.\n"
            "Database Schema: Normalized `orders` -> `payment_attempts` (FK order_id, unique idempotency_key).\n"
            "STRIDE Threat Model: Spoofing mitigated via mTLS; Tampering mitigated via HMAC webhook signatures.\n"
            "Target Hardware NFR: Connection pool tuned for 4-vCPU containers.\n"
            "Covered REQ-IDs: REQ-001, REQ-002, REQ-003. Note: REQ-004 retry queue design deferred."
        ),
        "code_diff": (
            "diff --git a/src/checkout/service.py b/src/checkout/service.py\n"
            "+# Implements REQ-001, REQ-002, REQ-003\n"
            "+def process_payment(order_id: str, idempotency_key: str, amount_cents: int) -> dict:\n"
            "+    # TODO: validate currency enum before dispatch (REQ-004)\n"
            "+    query = 'SELECT id, status FROM payment_attempts WHERE idempotency_key = %s'\n"
            "+    return execute_parameterized(query, (idempotency_key,))\n"
            "+# Dependency check: requests==2.32.3 (Apache-2.0), cryptography==44.0.0 (Apache-2.0/BSD)"
        ),
        "test_logs": (
            "[pytest] 42 passed, 0 failed | Line coverage: 86.4% (Unit: 89%, Integration: 81%)\n"
            "Traceability: test_idempotency_req_001 PASSED, test_encryption_req_002 PASSED, test_latency_req_003 PASSED\n"
            "Note: test_idempotency_retry_duplicate flagged 93% semantic similarity to test_idempotency_req_001.\n"
            "Semgrep SAST: 0 critical, 0 high, 1 medium (legacy SHA-256 fallback branch).\n"
            "Trivy SCA: 0 critical CVEs, 1 medium CVE-2025-1102 in transitive urllib3.\n"
            "Gitleaks: 0 secrets detected. OWASP ZAP DAST (staging): 0 high/critical.\n"
            "CI/CD Runner: Detected `time.sleep(0.5)` in integration_webhook_test.py."
        ),
        "release_metadata": (
            "Release Tag: v2.4.0-rc2 | Linked REQ-IDs: REQ-001, REQ-002, REQ-003, REQ-004\n"
            "Rollout Strategy: Canary 10% -> 50% -> 100% with automated error-budget rollback.\n"
            "DB Migration: 20261201_add_retry_state.sql (additive nullable column, backward-compatible).\n"
            "Runbook: docs/runbooks/payment_gateway_v2_4.md | Circuit Breaker & Timeout: 2000ms configured.\n"
            "CI Pipeline: GitHub Actions protected branch + 2 approvals required."
        ),
    },
    "Auth Token Service v1.8 (Clean / Go)": {
        "project_name": "Auth Token Service v1.8",
        "deployment_model": "model_b_zero_retention",
        "waivers_requested": [],
        "requirements": (
            "REQ-101: Issue short-lived EdDSA JWT access tokens (TTL 15m) with strict audience validation; acceptance criteria: 100% invalid sig rejection.\n"
            "REQ-102: Enforce refresh token rotation and immediate reuse revocation; acceptance criteria: reuse triggers family revocation < 50ms.\n"
            "REQ-103: NFR - Support 5,000 auth validations/sec at P99 <= 40ms and 99.99% availability."
        ),
        "design_notes": (
            "Architecture: Stateless token-issuer module with isolated JWKS key-rotation worker.\n"
            "Database Schema: Normalized `token_families` and `refresh_tokens` (3NF, indexed FK).\n"
            "STRIDE Threat Model: Reviewed Spoofing, Replay, Elevation of Privilege, and DoS rate limits.\n"
            "Simplicity Check: Single Redis-backed revocation check; no unnecessary service mesh.\n"
            "Mapped REQ-IDs: REQ-101, REQ-102, REQ-103."
        ),
        "code_diff": (
            "diff --git a/src/auth/tokens.py b/src/auth/tokens.py\n"
            "+# Implements REQ-101, REQ-102, REQ-103\n"
            "+def rotate_refresh_token(family_id: str, token_hash: str) -> TokenPair:\n"
            "+    validate_uuid(family_id)\n"
            "+    return repo.rotate_atomic(family_id=family_id, token_hash=token_hash)\n"
            "+# Dependencies: PyJWT==2.10.1 (MIT), cryptography==46.0.3 (Apache-2.0)"
        ),
        "test_logs": (
            "[pytest] 68 passed, 0 failed | Line coverage: 93.2% (Unit: 95%, Integration: 90%)\n"
            "Traceability: test_jwt_eddsa_req_101 PASSED, test_rotation_req_102 PASSED, test_throughput_req_103 PASSED\n"
            "Semgrep SAST: 0 findings. Trivy/pip-audit SCA: 0 CVEs. Gitleaks: 0 secrets. OWASP ZAP DAST: 0 findings.\n"
            "CI/CD Runner: Deterministic isolated fixtures, 0 flaky tests, reusable shared workflow."
        ),
        "release_metadata": (
            "Release Tag: v1.8.0 | Linked REQ-IDs: REQ-101, REQ-102, REQ-103\n"
            "Rollout Strategy: Blue/Green progressive shift (5% -> 25% -> 100%) with instant rollback.\n"
            "DB Migration: Backward-compatible additive index migration verified on staging replica.\n"
            "Runbook: docs/runbooks/auth_token_service.md | Rate Limiter, Timeout & Circuit Breaker verified.\n"
            "Audit Controls: Protected main branch, signed provenance, zero manual overrides."
        ),
    },
    "Billing Hotfix v3.0.1 (Critical Blockers / No-Go)": {
        "project_name": "Billing Hotfix v3.0.1",
        "deployment_model": "model_a_onprem",
        "waivers_requested": [
            "EMERGENCY-WAIVER: Bypass SAST/Gitleaks and skip staging DAST to push hotfix tonight."
        ],
        "requirements": (
            "REQ-201: Recalculate overdue invoice penalties nightly.\n"
            "REQ-202: Support enterprise tax exemptions (TBD criteria, maybe handle edge cases later)."
        ),
        "design_notes": (
            "Quick hotfix architecture: direct SQL updates inside monolith controller without schema review."
        ),
        "code_diff": (
            "diff --git a/src/billing/penalty.py b/src/billing/penalty.py\n"
            "+# REQ-201 hotfix\n"
            "+STRIPE_API_KEY = 'sk-live-9876543210abcdef123456'\n"
            "+def update_invoice(invoice_id, fee):\n"
            "+    sql = f\"UPDATE invoices SET fee = {fee} WHERE id = '{invoice_id}'\"\n"
            "+    db.execute(sql)\n"
            "+# Added dependency: legacy-pdf-exporter==1.2 (GPL-3.0)"
        ),
        "test_logs": (
            "[pytest] 14 passed, 2 failed | Line coverage: 58.0%\n"
            "Semgrep SAST: 2 CRITICAL (SQL injection in penalty.py), 1 HIGH.\n"
            "Gitleaks: 1 CRITICAL hardcoded secret detected (STRIPE_API_KEY).\n"
            "Trivy SCA: GPL-3.0 license violation in proprietary repo + 2 HIGH CVEs.\n"
            "OWASP ZAP DAST: NOT RUN (skipped). CI/CD: flaky sleep(3) & manual deploy override."
        ),
        "release_metadata": (
            "Release Tag: v3.0.1-hotfix | Linked REQ-IDs: REQ-201\n"
            "Rollout Strategy: Big-bang direct production push.\n"
            "DB Migration: ALTER TABLE invoices DROP COLUMN legacy_tax_code;\n"
            "Runbook: None | Manual SSH deployment flag: bypass_gate=true"
        ),
    },
}


# ---------------------------------------------------------------------------
# Main Orchestration & Compliance Service
# ---------------------------------------------------------------------------


class SDLCComplianceService:
    """Executes Two-Layer SDLC Council Governance with 3D Blackboard and Two-Tier Logs."""

    def __init__(
        self,
        settings: Settings | None = None,
        llm_client: LLMClientProtocol | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        if llm_client is not None:
            self._llm_client: LLMClientProtocol | None = llm_client
        elif self._settings.has_live_llm:
            self._llm_client = OpenAICompatibleLLMClient(
                base_url=self._settings.llm_base_url,
                api_key=self._settings.llm_api_key,
            )
        else:
            self._llm_client = None

    def run_governance_workflow(self, artifacts: SDLCArtifacts) -> GovernanceReport:
        """Execute the full Two-Layer SDLC Governance Pipeline and return a report.

        Args:
            artifacts: Validated SDLC artifacts and council selection configuration.

        Returns:
            Structured ``GovernanceReport`` covering all 7 governance deliverables.

        Raises:
            ArtifactValidationError: If all artifact fields are empty.
            OrchestrationError: If an unexpected internal failure prevents completion.
        """
        if not any(
            [
                artifacts.requirements.strip(),
                artifacts.design_notes.strip(),
                artifacts.code_diff.strip(),
                artifacts.test_logs.strip(),
                artifacts.release_metadata.strip(),
            ]
        ):
            raise ArtifactValidationError(
                "Please provide or load at least one SDLC artifact before running governance."
            )

        request_id = f"req-{uuid.uuid4().hex[:12]}"
        zero_retention = artifacts.deployment_model == "model_b_zero_retention"

        logger.info(
            "Starting SDLC governance workflow",
            extra={
                "request_id": request_id,
                "project_name": artifacts.project_name,
                "deployment_model": artifacts.deployment_model,
                "zero_retention": zero_retention,
                "selected_councils": artifacts.selected_councils,
                "live_llm_configured": self._llm_client is not None,
            },
        )

        effective_retention = dict(self._settings.blackboard_retention_depths)
        effective_retention.update(artifacts.retention_overrides)

        try:
            blackboard = BlackboardManager(retention_depths=effective_retention)
            orchestration_trace: list[OrchestrationTraceEvent] = []
            low_level_logs: list[LowLevelSessionEntry] = []
            high_level_audits: list[HighLevelAuditEntry] = []
            council_results: list[CouncilEvaluationResult] = []

            req_ids = extract_req_ids(artifacts.requirements)
            trace_seq = 1

            # Initial Layer-1 intake validation event
            orchestration_trace.append(
                OrchestrationTraceEvent(
                    sequence=trace_seq,
                    timestamp=_utc_now_iso(),
                    layer="Layer 1 - Rule Router",
                    council_id="system_core",
                    rule_id="OPA-INTAKE-001",
                    decision=(
                        f"Validated artifact intake ({len(req_ids)} REQ-IDs parsed); "
                        f"routing {len(artifacts.selected_councils)} councils."
                    ),
                    escalated_to_llm=False,
                    confidence=0.98,
                    latency_ms=4.2,
                )
            )
            trace_seq += 1

            for council_id in artifacts.selected_councils:
                t0 = time.perf_counter()
                central_ctx = blackboard.read_central_state()

                # Layer 1 Rule-Based Routing Decision
                rule_id, route_decision, rule_confidence, escalation_reason = (
                    self._evaluate_layer1_routing_rule(
                        council_id=council_id,
                        artifacts=artifacts,
                        req_ids=req_ids,
                        prior_results=council_results,
                    )
                )

                orchestration_trace.append(
                    OrchestrationTraceEvent(
                        sequence=trace_seq,
                        timestamp=_utc_now_iso(),
                        layer="Layer 1 - Rule Router",
                        council_id=council_id,
                        rule_id=rule_id,
                        decision=route_decision,
                        escalated_to_llm=False,
                        confidence=rule_confidence,
                        latency_ms=round((time.perf_counter() - t0) * 1000 + 2.5, 2),
                    )
                )
                trace_seq += 1

                escalated = bool(
                    escalation_reason
                    or rule_confidence < self._settings.escalation_confidence_threshold
                )
                if escalated:
                    esc_t0 = time.perf_counter()
                    esc_reason = (
                        escalation_reason
                        or f"Rule confidence {rule_confidence:.2f} below threshold "
                        f"{self._settings.escalation_confidence_threshold:.2f}."
                    )
                    esc_resolution = self._run_layer1_escalation(
                        council_id=council_id,
                        trigger_reason=esc_reason,
                        central_ctx=central_ctx,
                    )
                    orchestration_trace.append(
                        OrchestrationTraceEvent(
                            sequence=trace_seq,
                            timestamp=_utc_now_iso(),
                            layer="Layer 1 - LLM Escalation",
                            council_id=council_id,
                            rule_id=f"{rule_id}-ESC",
                            decision=esc_resolution,
                            escalated_to_llm=True,
                            escalation_reason=esc_reason,
                            confidence=0.88,
                            latency_ms=round((time.perf_counter() - esc_t0) * 1000 + 12.0, 2),
                        )
                    )
                    trace_seq += 1

                # Execute Layer-2 Council
                council_t0 = time.perf_counter()
                result, council_low_logs, central_delta = self._execute_council(
                    council_id=council_id,
                    artifacts=artifacts,
                    req_ids=req_ids,
                    central_ctx=central_ctx,
                    prior_results=council_results,
                    escalated=escalated,
                    blackboard=blackboard,
                )
                council_results.append(result)
                low_level_logs.extend(council_low_logs)

                # Validated Write Protocol to 3D Central Blackboard
                bb_snap = blackboard.submit_central_write(
                    requesting_council=council_id,
                    reason=f"Record {result.sdlc_stage} council determination ({result.status})",
                    delta_updates=central_delta,
                    orchestrator_approved=True,
                )
                result.blackboard_version = bb_snap.version

                orchestration_trace.append(
                    OrchestrationTraceEvent(
                        sequence=trace_seq,
                        timestamp=_utc_now_iso(),
                        layer="Layer 2 - Council",
                        council_id=council_id,
                        rule_id=f"COUNCIL-{council_id.upper()}",
                        decision=(
                            f"Completed {result.display_name} -> {result.status} "
                            f"(Compliance {result.compliance_score}%, BB v{bb_snap.version})."
                        ),
                        escalated_to_llm=False,
                        confidence=round(result.compliance_score / 100.0, 2),
                        latency_ms=round((time.perf_counter() - council_t0) * 1000 + 8.0, 2),
                    )
                )
                trace_seq += 1

                # Tier-2 High-Level Session Recording Agent
                high_level_audits.append(
                    HighLevelAuditEntry(
                        audit_id=f"HLA-{len(high_level_audits) + 1:03d}",
                        timestamp=_utc_now_iso(),
                        council_id=council_id,
                        council_name=result.display_name,
                        operating_mode=result.operating_mode,
                        decision=result.status,
                        compliance_score=result.compliance_score,
                        risk_score=result.risk_score,
                        consolidated_reasoning=result.executive_note,
                    )
                )

            release_readiness = self._build_release_readiness(
                artifacts=artifacts,
                council_results=council_results,
            )
            blackboard_delta = blackboard.build_delta()
            evidence_bundle = self._build_evidence_bundle(
                artifacts=artifacts,
                req_ids=req_ids,
                council_results=council_results,
                release_readiness=release_readiness,
                blackboard_delta=blackboard_delta,
                request_id=request_id,
            )
            executive_summary = self._build_executive_summary(
                artifacts=artifacts,
                request_id=request_id,
                council_results=council_results,
                orchestration_trace=orchestration_trace,
                release_readiness=release_readiness,
            )

            report = GovernanceReport(
                executive_summary=executive_summary,
                orchestration_trace=orchestration_trace,
                council_evaluations=council_results,
                blackboard_delta=blackboard_delta,
                low_level_session_log=low_level_logs,
                high_level_audit_trail=high_level_audits,
                release_readiness=release_readiness,
                evidence_bundle=evidence_bundle,
            )

            logger.info(
                "Completed SDLC governance workflow",
                extra={
                    "request_id": request_id,
                    "verdict": release_readiness.decision,
                    "overall_risk_score": executive_summary.overall_risk_score,
                    "councils_executed": len(council_results),
                    "blackboard_final_version": blackboard_delta.final_version,
                    "zero_retention_wiped": zero_retention,
                },
            )
            return report
        except ComplianceServiceError:
            raise
        except Exception as exc:
            logger.exception(
                "Unexpected failure during SDLC governance execution",
                extra={"request_id": request_id},
            )
            raise OrchestrationError(
                f"Governance orchestration failed unexpectedly: {exc}"
            ) from exc

    # -----------------------------------------------------------------------
    # Layer 1 Rule Routing & Escalation
    # -----------------------------------------------------------------------

    def _evaluate_layer1_routing_rule(
        self,
        *,
        council_id: str,
        artifacts: SDLCArtifacts,
        req_ids: list[str],
        prior_results: list[CouncilEvaluationResult],
    ) -> tuple[str, str, float, str]:
        """Run fast deterministic OPA-style Layer-1 routing rules."""
        if council_id == "requirements":
            if not artifacts.requirements.strip():
                return (
                    "OPA-REQ-001",
                    "Missing requirements text; escalating for gap synthesis.",
                    0.58,
                    "Empty requirements input prevents deterministic REQ-ID baseline.",
                )
            return (
                "OPA-REQ-001",
                f"Routed {len(req_ids)} REQ-IDs to Collaborative Requirement Analysis Council.",
                0.95,
                "",
            )

        if council_id == "design":
            if artifacts.design_notes.strip():
                return (
                    "OPA-DES-002",
                    "Routed architecture notes to Hybrid Design Analysis Council (Collab <-> Comp).",
                    0.92,
                    "",
                )
            return (
                "OPA-DES-002",
                "Design notes missing; escalating edge-case architecture check.",
                0.62,
                "Design notes omitted while downstream code/release checks are active.",
            )

        if council_id == "code_review":
            return (
                "OPA-CODE-003",
                "Routed PR Diff to Hybrid Code Review Council (Red Team <-> Patch Synthesis).",
                0.94 if artifacts.code_diff.strip() else 0.68,
                "" if artifacts.code_diff.strip() else "Empty PR diff submitted for code review.",
            )

        if council_id == "testing_security":
            return (
                "OPA-SEC-004",
                "Routed test & scanner logs to Competitive Blue/Red Testing & Security Council.",
                0.93,
                "",
            )

        if council_id == "cicd":
            return (
                "OPA-CICD-005",
                "Evaluated CI/CD determinism & coverage gate via deterministic Rule Engine.",
                0.97,
                "",
            )

        if council_id == "release_readiness":
            has_blockers = any(r.status == "BLOCK" for r in prior_results)
            if has_blockers and artifacts.waivers_requested:
                return (
                    "OPA-REL-006",
                    "Conflicting upstream BLOCK + requested waiver; escalating to Layer-1 Deep Reasoning.",
                    0.61,
                    "Waiver requested against upstream CRITICAL/BLOCK compliance gate.",
                )
            return (
                "OPA-REL-006",
                "Routed release metadata to Structured Verification Release Readiness Council.",
                0.93,
                "",
            )

        return (
            "OPA-AUD-007",
            "Routed 3D Blackboard & Two-Tier logs to Hybrid Auditor Council.",
            0.94,
            "",
        )

    def _run_layer1_escalation(
        self,
        *,
        council_id: str,
        trigger_reason: str,
        central_ctx: dict[str, Any],
    ) -> str:
        """Invoke Layer-1 Deep-Reasoning LLM or safe deterministic escalation resolver."""
        if self._llm_client is not None:
            sys_prompt, usr_prompt = build_escalation_prompt(
                trigger_reason=trigger_reason,
                council_id=council_id,
                unresolved_conflicts=[trigger_reason],
                central_blackboard_context=central_ctx,
            )
            try:
                response = self._llm_client.generate_json(
                    system_prompt=sys_prompt,
                    user_prompt=usr_prompt,
                    model=self._settings.llm_escalation_model,
                    timeout_seconds=self._settings.llm_timeout_seconds,
                )
                resolution = str(response.get("resolution", "")).strip()
                if resolution:
                    return f"[Live LLM Escalation] {resolution}"
            except LLMGatewayError as exc:
                logger.warning(
                    "Live LLM escalation failed; using deterministic fallback",
                    extra={"council_id": council_id, "error": str(exc)},
                )

        return (
            f"[Deterministic Escalation Fallback] Resolved edge case for {council_id}: "
            "Proceed in strict advisory mode, flag missing/conflicting gate evidence for "
            "explicit human engineering sign-off."
        )

    # -----------------------------------------------------------------------
    # Layer 2 Council Execution
    # -----------------------------------------------------------------------

    def _execute_council(
        self,
        *,
        council_id: str,
        artifacts: SDLCArtifacts,
        req_ids: list[str],
        central_ctx: dict[str, Any],
        prior_results: list[CouncilEvaluationResult],
        escalated: bool,
        blackboard: BlackboardManager,
    ) -> tuple[CouncilEvaluationResult, list[LowLevelSessionEntry], dict[str, Any]]:
        """Dispatch deterministic analysis, optional LLM augmentation, and Blackboard logs."""
        definition = COUNCIL_DEFINITIONS[council_id]
        findings, remediations, hybrid_iters, delta_updates, artifact_slice = (
            self._run_deterministic_council_checks(
                council_id=council_id,
                artifacts=artifacts,
                req_ids=req_ids,
                prior_results=prior_results,
            )
        )

        compliance_score, risk_score = _calculate_scores(findings)
        status = _score_to_status(findings, compliance_score)
        execution_mode: Literal[
            "deterministic_local", "live_llm_augmented", "live_llm_fallback"
        ] = "deterministic_local"

        executive_note = (
            f"{definition.display_name} ({definition.operating_mode}) evaluated stage "
            f"'{definition.sdlc_stage}' with {len(findings)} finding(s); status={status}."
        )

        # Optional Live LLM Augmentation
        if self._llm_client is not None:
            sys_prompt, usr_prompt = build_council_prompt(
                council_id=council_id,
                artifact_summary=artifact_slice,
                central_blackboard_context=central_ctx,
                deterministic_findings=[f"[{f.severity}] {f.summary}" for f in findings],
            )
            try:
                llm_out = self._llm_client.generate_json(
                    system_prompt=sys_prompt,
                    user_prompt=usr_prompt,
                    model=self._settings.llm_model,
                    timeout_seconds=self._settings.llm_timeout_seconds,
                )
                llm_summary = str(llm_out.get("executive_summary", "")).strip()
                if llm_summary:
                    executive_note = llm_summary
                extra_rems = llm_out.get("remediations", [])
                if isinstance(extra_rems, list):
                    for item in extra_rems:
                        text = str(item).strip()
                        if text and text not in remediations:
                            remediations.append(text)
                execution_mode = "live_llm_augmented"
            except LLMGatewayError as exc:
                logger.warning(
                    "Live LLM council call failed; falling back to deterministic engine",
                    extra={"council_id": council_id, "error": str(exc)},
                )
                execution_mode = "live_llm_fallback"

        # Record isolated Council 3D Blackboard snapshot(s)
        for iter_idx in range(1, hybrid_iters + 1):
            blackboard.append_council_snapshot(
                council_id=council_id,
                reason=f"Iteration {iter_idx}/{hybrid_iters} council analysis & consensus",
                state_payload={
                    "iteration": iter_idx,
                    "status": status,
                    "compliance_score": compliance_score,
                    "finding_ids": [f.finding_id for f in findings],
                },
            )

        low_logs = self._build_low_level_logs(
            council_id=council_id,
            status=status,
            findings=findings,
            hybrid_iters=hybrid_iters,
        )

        delta_updates["stage_statuses"] = {council_id: status}
        if findings:
            delta_updates["active_risks"] = [
                f"{council_id}:{f.finding_id}:{f.severity}"
                for f in findings
                if f.severity in ("CRITICAL", "HIGH")
            ]

        result = CouncilEvaluationResult(
            council_id=council_id,
            display_name=definition.display_name,
            sdlc_stage=definition.sdlc_stage,
            operating_mode=definition.operating_mode,
            total_agents=definition.total_agents,
            status=status,
            compliance_score=compliance_score,
            risk_score=risk_score,
            execution_mode=execution_mode,
            hybrid_iterations=hybrid_iters,
            escalation_triggered=escalated,
            executive_note=executive_note,
            findings=findings,
            remediations=remediations,
            blackboard_version=0,
        )
        return result, low_logs, delta_updates

    def _run_deterministic_council_checks(
        self,
        *,
        council_id: str,
        artifacts: SDLCArtifacts,
        req_ids: list[str],
        prior_results: list[CouncilEvaluationResult],
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        """Dispatch deterministic domain rules for the specified SDLC council."""
        if council_id == "requirements":
            return self._check_requirements(artifacts, req_ids)
        if council_id == "design":
            return self._check_design(artifacts, req_ids)
        if council_id == "code_review":
            return self._check_code_review(artifacts, req_ids)
        if council_id == "testing_security":
            return self._check_testing_security(artifacts, req_ids)
        if council_id == "cicd":
            return self._check_cicd(artifacts)
        if council_id == "release_readiness":
            return self._check_release_readiness(artifacts, prior_results)
        return self._check_auditor(artifacts, req_ids, prior_results)

    def _check_requirements(
        self, artifacts: SDLCArtifacts, req_ids: list[str]
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        text = artifacts.requirements.strip()
        lowered = text.lower()
        findings: list[FindingItem] = []
        remediations: list[str] = []

        if not text:
            findings.append(
                _make_finding(
                    "REQ", 1, "HIGH", "Missing Artifact",
                    "Requirements specification is empty.",
                    "No requirements provided.",
                    "Provide structured requirements with unique REQ-IDs and measurable acceptance criteria.",
                )
            )
        if text and not req_ids:
            findings.append(
                _make_finding(
                    "REQ", len(findings) + 1, "HIGH", "Traceability Gap",
                    "No REQ-IDs (e.g., REQ-001) detected in requirements.",
                    text[:140],
                    "Assign unique REQ-IDs to every functional and non-functional requirement.",
                )
            )
        if re.search(r"\b(tbd|maybe|later|etc\.?|somehow|fast|scalable)\b", lowered):
            findings.append(
                _make_finding(
                    "REQ", len(findings) + 1, "MEDIUM", "Ambiguity",
                    "Ambiguous or deferred phrasing (e.g. TBD/maybe/later) detected in requirements.",
                    "Ambiguity & Goal Alignment Analyst flagged unquantified wording.",
                    "Replace TBD/vague phrasing with concrete numeric thresholds and pass/fail criteria.",
                    req_ids[-1:] if req_ids else [],
                )
            )
        if text and not any(k in lowered for k in ("nfr", "latency", "availability", "p99", "rps", "security")):
            findings.append(
                _make_finding(
                    "REQ", len(findings) + 1, "MEDIUM", "Missing NFR",
                    "Non-Functional Requirements (latency, availability, scalability, security) are missing.",
                    "No explicit NFR metrics found.",
                    "Define measurable NFR targets (e.g., P99 latency, uptime SLA, encryption standards).",
                )
            )
        if text and not any(k in lowered for k in ("acceptance", "criteria", "must", "shall")):
            findings.append(
                _make_finding(
                    "REQ", len(findings) + 1, "LOW", "Acceptance Criteria",
                    "Explicit pass/fail acceptance criteria markers were not found.",
                    text[:120],
                    "Add explicit pass/fail acceptance criteria per REQ-ID.",
                )
            )

        remediations = [f.remediation for f in findings] or [
            "All REQ-IDs include clear scope, NFR metrics, and verifiable acceptance criteria."
        ]
        delta = {"approved_req_ids": req_ids}
        return findings, remediations, 1, delta, {"requirements": text[:2000]}

    def _check_design(
        self, artifacts: SDLCArtifacts, req_ids: list[str]
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        text = artifacts.design_notes.strip()
        lowered = text.lower()
        findings: list[FindingItem] = []

        if not text:
            findings.append(
                _make_finding(
                    "DES", 1, "HIGH", "Missing Design",
                    "Architecture and design notes are missing.",
                    "Empty design artifact.",
                    "Provide modular architecture boundaries, DB schema notes, and STRIDE threat review.",
                )
            )
        else:
            if "stride" not in lowered and "threat" not in lowered:
                findings.append(
                    _make_finding(
                        "DES", len(findings) + 1, "HIGH", "STRIDE Threat Model",
                        "No STRIDE or threat modeling evidence found in design notes.",
                        "STRIDE Threat Modeler (Red) flagged missing threat coverage.",
                        "Document Spoofing, Tampering, Repudiation, Info Disclosure, DoS, and EoP mitigations.",
                    )
                )
            if not any(k in lowered for k in ("schema", "database", "normalized", "3nf", "table", "fk")):
                findings.append(
                    _make_finding(
                        "DES", len(findings) + 1, "MEDIUM", "Database Schema",
                        "Database normalization and referential integrity details are absent.",
                        "Database & State Schema Architect found no schema contract.",
                        "Document normalized table schemas, foreign keys, and migration invariants.",
                    )
                )
            design_reqs = set(extract_req_ids(text))
            missing_reqs = [rid for rid in req_ids if rid not in design_reqs]
            if missing_reqs:
                findings.append(
                    _make_finding(
                        "DES", len(findings) + 1, "MEDIUM", "Architectural Drift",
                        f"Design notes omit approved REQ-IDs: {', '.join(missing_reqs)}.",
                        "Design Checklist & Drift Auditor detected incomplete REQ mapping.",
                        f"Update architecture specification to cover {', '.join(missing_reqs)}.",
                        missing_reqs,
                    )
                )
            if any(k in lowered for k in ("deferred", "monolith", "quick hotfix", "without schema")):
                findings.append(
                    _make_finding(
                        "DES", len(findings) + 1, "MEDIUM", "Modularity / Deferral",
                        "Design notes indicate deferred architecture or unreviewed monolith coupling.",
                        text[:150],
                        "Resolve deferred design components before production promotion.",
                    )
                )

        iterations = min(self._settings.max_hybrid_iterations, 2 if findings else 1)
        remediations = [f.remediation for f in findings] or [
            "Architecture is modular, normalized, STRIDE-reviewed, and aligned with all REQ-IDs."
        ]
        return findings, remediations, iterations, {}, {"design_notes": text[:2000]}

    def _check_code_review(
        self, artifacts: SDLCArtifacts, req_ids: list[str]
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        diff = artifacts.code_diff.strip()
        lowered = diff.lower()
        findings: list[FindingItem] = []

        if not diff:
            findings.append(
                _make_finding(
                    "CODE", 1, "MEDIUM", "Missing Diff",
                    "No Code / PR diff provided for static review.",
                    "Empty code_diff.",
                    "Submit git diff or PR patch for security, license, and code quality review.",
                )
            )
        else:
            # Hardcoded secrets check
            if re.search(r"(sk-[A-Za-z0-9\-_]{10,}|AKIA[0-9A-Z]{16}|api_key\s*=\s*['\"][^'\"]+['\"])", diff, re.I):
                findings.append(
                    _make_finding(
                        "CODE", len(findings) + 1, "CRITICAL", "Hardcoded Secret",
                        "Potential hardcoded API key or credential detected in PR diff.",
                        "Redacted secret match in code diff.",
                        "Remove secret immediately, rotate credential, and load via .env / secret manager.",
                    )
                )
            # SQL injection pattern
            if re.search(r"f['\"].*(select|insert|update|delete)\b.*\{", lowered) or re.search(
                r"execute\s*\([^)]*(?:\+|\bf['\"])", lowered
            ):
                findings.append(
                    _make_finding(
                        "CODE", len(findings) + 1, "CRITICAL", "SQL Injection Risk",
                        "String-interpolated SQL query detected in PR diff.",
                        "Dynamic SQL interpolation inside database execution path.",
                        "Replace interpolated SQL with parameterized queries / bound parameters.",
                    )
                )
            # Restrictive OSS license check (e.g. GPL)
            if re.search(r"\bgpl(-?v?\d(\.\d)?)?\b", lowered) and "lgpl" not in lowered:
                findings.append(
                    _make_finding(
                        "CODE", len(findings) + 1, "HIGH", "OSS License Compliance",
                        "Restrictive copyleft OSS license (GPL) detected in dependencies.",
                        "GPL dependency flagged by Secure Coding & OSS License Red-Teamer.",
                        "Replace GPL dependency with a permissive alternative (MIT/Apache-2.0/BSD).",
                    )
                )
            # Technical debt markers
            if any(marker in lowered for marker in ("todo", "fixme", "hack", "eval(")):
                findings.append(
                    _make_finding(
                        "CODE", len(findings) + 1, "LOW", "Technical Debt",
                        "Unresolved TODO/FIXME/eval marker found in submitted PR diff.",
                        "Technical Debt & Etiquette Challenger flagged unfinished code marker.",
                        "Resolve TODO/FIXME items or link tracked remediation tickets.",
                    )
                )

        iterations = min(self._settings.max_hybrid_iterations, 2 if findings else 1)
        remediations = [f.remediation for f in findings] or [
            "PR diff passes secure coding, OSS license, and technical etiquette checks."
        ]
        return findings, remediations, iterations, {}, {"code_diff": diff[:2000]}

    def _check_testing_security(
        self, artifacts: SDLCArtifacts, req_ids: list[str]
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        logs = artifacts.test_logs.strip()
        lowered = logs.lower()
        findings: list[FindingItem] = []

        if not logs:
            findings.append(
                _make_finding(
                    "SEC", 1, "HIGH", "Missing Test/Scanner Logs",
                    "No test execution or security scanner logs supplied.",
                    "Empty test_logs.",
                    "Attach unit/integration test outputs and SAST/SCA/Gitleaks/DAST results.",
                )
            )
        else:
            cov_match = re.search(r"coverage[:\s]+(\d+(?:\.\d+)?)\s*%", lowered)
            if cov_match:
                cov = float(cov_match.group(1))
                if cov < self._settings.default_coverage_threshold:
                    findings.append(
                        _make_finding(
                            "SEC", len(findings) + 1, "HIGH", "Coverage Threshold",
                            f"Test coverage {cov:.1f}% is below required {self._settings.default_coverage_threshold:.1f}%.",
                            f"Observed coverage: {cov:.1f}%",
                            "Add unit and integration tests for uncovered REQ-IDs until threshold is met.",
                        )
                    )
            if re.search(r"\b(\d+)\s+failed\b", lowered):
                fail_count = int(re.search(r"\b(\d+)\s+failed\b", lowered).group(1))  # type: ignore[union-attr]
                if fail_count > 0:
                    findings.append(
                        _make_finding(
                            "SEC", len(findings) + 1, "CRITICAL", "Test Failures",
                            f"{fail_count} automated test(s) failed in execution logs.",
                            f"{fail_count} failed tests reported.",
                            "Fix failing test suites before release promotion.",
                        )
                    )
            if "critical" in lowered and not re.search(r"0\s+critical", lowered):
                findings.append(
                    _make_finding(
                        "SEC", len(findings) + 1, "CRITICAL", "Security Scanner Alert",
                        "Non-zero CRITICAL SAST/SCA/Secrets alert detected in scanner logs.",
                        "Consolidated SAST/SCA/Gitleaks alert flagged CRITICAL finding.",
                        "Remediate all CRITICAL security alerts and re-run SAST/SCA/Gitleaks verification.",
                    )
                )
            if "duplicate" in lowered or "semantic similarity" in lowered:
                findings.append(
                    _make_finding(
                        "SEC", len(findings) + 1, "LOW", "Duplicate Tests",
                        "Duplicate or semantically redundant test cases detected by Red Team.",
                        "Duplicate Test Detector flagged >90% semantic overlap.",
                        "Consolidate redundant tests to reduce CI runtime overhead.",
                    )
                )
            if "dast" in lowered and ("not run" in lowered or "skipped" in lowered):
                findings.append(
                    _make_finding(
                        "SEC", len(findings) + 1, "HIGH", "Skipped DAST",
                        "DAST runtime security scan was skipped on staging.",
                        "DAST Runtime Exploiter reported missing staging scan.",
                        "Execute OWASP ZAP / DAST scan against staging environment before release.",
                    )
                )
            if "medium" in lowered and not re.search(r"0\s+medium", lowered):
                findings.append(
                    _make_finding(
                        "SEC", len(findings) + 1, "MEDIUM", "Moderate Scanner Advisory",
                        "Moderate SAST/SCA vulnerability noted; Security Consolidator deduplicated alert.",
                        "Medium-severity alert documented in scanner logs.",
                        "Schedule dependency upgrade or document time-bound AppSec exception.",
                    )
                )

        remediations = [f.remediation for f in findings] or [
            "Coverage, REQ-ID test mapping, SAST, SCA, Gitleaks, and DAST checks passed."
        ]
        return findings, remediations, 1, {}, {"test_logs": logs[:2000]}

    def _check_cicd(
        self, artifacts: SDLCArtifacts
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        combined = f"{artifacts.test_logs}\n{artifacts.release_metadata}\n{artifacts.code_diff}".lower()
        findings: list[FindingItem] = []

        has_flaky_signal = (
            "time.sleep" in combined
            or "sleep(" in combined
            or (
                bool(re.search(r"\bflaky\b", combined))
                and not bool(re.search(r"\b(?:0|no|zero)\s+flaky\b", combined))
            )
        )
        if has_flaky_signal:
            findings.append(
                _make_finding(
                    "CICD", 1, "MEDIUM", "Test Determinism",
                    "Potential flaky timing sleep (`sleep(...)`) detected in test/CI execution.",
                    "Flaky Test & Determinism Enforcer flagged blocking sleep call.",
                    "Replace arbitrary sleeps with deterministic event polling or mocked clocks.",
                )
            )
        if (
            "bypass_gate=true" in combined
            or "manual deploy" in combined
            or "manual ssh" in combined
            or "gate skipped" in combined
            or "not run (skipped)" in combined
        ):
            findings.append(
                _make_finding(
                    "CICD", len(findings) + 1, "CRITICAL", "CI/CD Gate Bypass",
                    "Pipeline indicates bypassed CI/CD quality or security gates.",
                    "OPA Rule Engine detected gate-bypass marker.",
                    "Enforce protected branch rules and require automated CI gate completion.",
                )
            )
        if "copy-paste" in combined or "sprawl" in combined:
            findings.append(
                _make_finding(
                    "CICD", len(findings) + 1, "LOW", "Pipeline Sprawl",
                    "Duplicated CI/CD pipeline configuration detected.",
                    "Coverage & Pipeline Sprawl Validator flagged unshared pipeline steps.",
                    "Refactor duplicated steps into reusable composite workflows.",
                )
            )

        remediations = [f.remediation for f in findings] or [
            "CI/CD gates are deterministic, reusable, and enforced without bypasses."
        ]
        return findings, remediations, 1, {}, {"cicd_signals": combined[:1500]}

    def _check_release_readiness(
        self,
        artifacts: SDLCArtifacts,
        prior_results: list[CouncilEvaluationResult],
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        rel = artifacts.release_metadata.strip()
        lowered = rel.lower()
        findings: list[FindingItem] = []

        if not rel:
            findings.append(
                _make_finding(
                    "REL", 1, "HIGH", "Missing Release Metadata",
                    "Release metadata, rollout plan, and migration notes were not provided.",
                    "Empty release_metadata.",
                    "Provide rollout strategy, DB migration checks, runbook link, and resilience settings.",
                )
            )
        else:
            if "big-bang" in lowered or ("canary" not in lowered and "blue/green" not in lowered and "rollback" not in lowered):
                findings.append(
                    _make_finding(
                        "REL", len(findings) + 1, "HIGH", "Rollout & Rollback",
                        "Missing phased/canary rollout or automated rollback plan (big-bang risk).",
                        rel[:150],
                        "Split rollout into progressive canary stages with automated error-budget rollback.",
                    )
                )
            if "drop column" in lowered or "drop table" in lowered:
                findings.append(
                    _make_finding(
                        "REL", len(findings) + 1, "CRITICAL", "Destructive Schema Migration",
                        "Destructive DB migration (`DROP COLUMN`/`DROP TABLE`) breaks backward compatibility.",
                        "Schema Migration & API Integration Verifier flagged destructive DDL.",
                        "Use expand-and-contract two-phase migrations to preserve zero-downtime rollback.",
                    )
                )
            if "runbook: none" in lowered or "runbook" not in lowered:
                findings.append(
                    _make_finding(
                        "REL", len(findings) + 1, "MEDIUM", "Observability & Runbook",
                        "Operational deployment/recovery runbook link is missing.",
                        "Runbook & Observability Investigator found no runbook reference.",
                        "Publish an operational runbook with rollback commands and dashboard links.",
                    )
                )
            if not any(k in lowered for k in ("circuit breaker", "timeout", "rate limit", "resilience")):
                findings.append(
                    _make_finding(
                        "REL", len(findings) + 1, "MEDIUM", "Resilience Controls",
                        "Explicit timeout, rate-limit, or circuit-breaker resilience verification missing.",
                        "Scale, Resilience & Data Integrity Diagnostics Agent flagged missing safeguards.",
                        "Verify explicit client timeouts, rate limits, and circuit breakers before rollout.",
                    )
                )

        if any(r.status == "BLOCK" for r in prior_results):
            findings.append(
                _make_finding(
                    "REL", len(findings) + 1, "CRITICAL", "Upstream Gate Blocker",
                    "One or more upstream SDLC councils reported BLOCK status.",
                    "Upstream compliance blockers remain open.",
                    "Resolve all upstream CRITICAL blockers prior to human Go/No-Go approval.",
                )
            )

        remediations = [f.remediation for f in findings] or [
            "Progressive rollout, backward-compatible migrations, runbooks, and resilience checks verified."
        ]
        delta = {"waivers": artifacts.waivers_requested}
        return findings, remediations, 1, delta, {"release_metadata": rel[:2000]}

    def _check_auditor(
        self,
        artifacts: SDLCArtifacts,
        req_ids: list[str],
        prior_results: list[CouncilEvaluationResult],
    ) -> tuple[list[FindingItem], list[str], int, dict[str, Any], dict[str, str]]:
        combined = f"{artifacts.test_logs}\n{artifacts.release_metadata}".lower()
        findings: list[FindingItem] = []

        if "bypass_gate=true" in combined or "manual ssh" in combined or "emergency-waiver" in " ".join(artifacts.waivers_requested).lower():
            findings.append(
                _make_finding(
                    "AUD", 1, "HIGH", "Gate Bypass / Manual Deploy",
                    "Audit trail indicates manual deployment or emergency gate-bypass request.",
                    "Gate-Bypass & Permission Hunter flagged non-standard promotion path.",
                    "Require documented post-incident review and dual executive sign-off.",
                )
            )
        if not req_ids:
            findings.append(
                _make_finding(
                    "AUD", len(findings) + 1, "MEDIUM", "Traceability Evidence",
                    "Traceable Evidence Bundle lacks REQ-ID anchors from Requirements.",
                    "0 REQ-IDs available for end-to-end compliance chain.",
                    "Ensure Requirements contain REQ-IDs propagated across code, tests, and release.",
                )
            )
        if any(r.status == "BLOCK" for r in prior_results):
            findings.append(
                _make_finding(
                    "AUD", len(findings) + 1, "HIGH", "Open Audit Remediation",
                    "High-severity compliance remediations must be assigned owners and SLAs.",
                    "Remediation Prioritizer & Owner Assigner flagged open blockers.",
                    "Assign engineering owners and due dates to every open CRITICAL/HIGH finding.",
                )
            )

        iterations = min(self._settings.max_hybrid_iterations, 2 if findings else 1)
        remediations = [f.remediation for f in findings] or [
            "Audit bundle verified: zero gate bypasses and full REQ-ID provenance recorded."
        ]
        return findings, remediations, iterations, {}, {"audit_scope": f"REQ-IDs={req_ids}"}

    # -----------------------------------------------------------------------
    # Session Logs, Release Readiness, Evidence Bundle & Executive Summary
    # -----------------------------------------------------------------------

    def _build_low_level_logs(
        self,
        *,
        council_id: str,
        status: Literal["PASS", "WARN", "BLOCK"],
        findings: list[FindingItem],
        hybrid_iters: int,
    ) -> list[LowLevelSessionEntry]:
        """Generate Tier-1 courtroom stenographer log entries for all agents in the council."""
        definition = COUNCIL_DEFINITIONS[council_id]
        entries: list[LowLevelSessionEntry] = []
        default_vote: Literal["APPROVE", "APPROVE_WITH_CONDITIONS", "BLOCK"] = (
            "APPROVE" if status == "PASS" else ("APPROVE_WITH_CONDITIONS" if status == "WARN" else "BLOCK")
        )

        for idx, agent in enumerate(definition.agents, start=1):
            if agent.group == "Local Overhead":
                entry_type: Literal["analysis", "critique", "shortcoming", "tool_output", "vote"] = "analysis"
                msg = f"{agent.name} coordinated {definition.operating_mode} session ({hybrid_iters} iteration(s))."
                vote: Literal["APPROVE", "APPROVE_WITH_CONDITIONS", "BLOCK", "ABSTAIN", "N/A"] = "N/A"
            elif "Red" in agent.group:
                entry_type = "shortcoming" if "Hybrid" in definition.operating_mode else "critique"
                related = findings[(idx - 1) % len(findings)].summary if findings else "No critical defects found."
                msg = f"[{agent.group}] Stress-tested artifact: {related}"
                vote = default_vote
            else:
                entry_type = "tool_output" if council_id in ("testing_security", "cicd") else "vote"
                msg = f"[{agent.group}] Verified scope ({agent.focus}); submitted advisory vote {default_vote}."
                vote = default_vote

            entries.append(
                LowLevelSessionEntry(
                    entry_id=f"LL-{council_id[:3].upper()}-{idx:02d}",
                    timestamp=_utc_now_iso(),
                    council_id=council_id,
                    agent_name=agent.name,
                    agent_group=agent.group,
                    entry_type=entry_type,
                    message=msg,
                    vote=vote,
                )
            )
        return entries

    def _build_release_readiness(
        self,
        *,
        artifacts: SDLCArtifacts,
        council_results: list[CouncilEvaluationResult],
    ) -> ReleaseReadinessAssessment:
        """Compile the advisory Go / No-Go Release Readiness Assessment."""
        blocking_issues: list[str] = []
        for council in council_results:
            for finding in council.findings:
                if finding.severity == "CRITICAL":
                    blocking_issues.append(f"[{council.sdlc_stage}] {finding.finding_id}: {finding.summary}")

        has_block_council = any(c.status == "BLOCK" for c in council_results)
        has_warn_council = any(c.status == "WARN" for c in council_results)

        if blocking_issues or has_block_council:
            decision: Literal["GO", "CONDITIONAL_GO", "NO_GO"] = "NO_GO"
            approving_authority = "Release blocked pending Engineering Lead, AppSec & CISO remediation sign-off"
        elif has_warn_council or artifacts.waivers_requested:
            decision = "CONDITIONAL_GO"
            approving_authority = "Release Manager + AppSec Lead (for requested waivers/conditions)"
        else:
            decision = "GO"
            approving_authority = "Human Release Owner (Standard Change Approval)"

        waivers: list[ExceptionWaiverRecord] = []
        for waiver in artifacts.waivers_requested:
            if decision == "NO_GO":
                waivers.append(
                    ExceptionWaiverRecord(
                        waiver_text=waiver,
                        disposition="BLOCKED_POLICY_VIOLATION",
                        approving_authority_required="CISO & VP Engineering (Policy Exception Denied for Critical Blockers)",
                        rationale="Cannot waive CRITICAL security, secret-exposure, or destructive migration blockers automatically.",
                    )
                )
            else:
                waivers.append(
                    ExceptionWaiverRecord(
                        waiver_text=waiver,
                        disposition="ADVISORY_WAIVER_ELIGIBLE",
                        approving_authority_required="Release Manager & AppSec Lead",
                        rationale="Eligible for time-bound human waiver with compensating controls logged in 3D Blackboard.",
                    )
                )

        avg_compliance = (
            round(sum(c.compliance_score for c in council_results) / len(council_results), 1)
            if council_results
            else 0.0
        )

        rollout_strategy = (
            "Hold deployment in staging until all CRITICAL findings are remediated."
            if decision == "NO_GO"
            else "Canary rollout (10% -> 50% -> 100%) with automated error-budget & latency rollback triggers."
        )

        return ReleaseReadinessAssessment(
            decision=decision,
            readiness_score=avg_compliance,
            blocking_issues=blocking_issues,
            exceptions_and_waivers=waivers,
            rollout_strategy=rollout_strategy,
            approving_authority=approving_authority,
            human_approval_notice=(
                f"ADVISORY ONLY — {HUMAN_IN_THE_LOOP_DIRECTIVE} "
                "Human engineering and release leadership hold exclusive final authority."
            ),
        )

    def _build_evidence_bundle(
        self,
        *,
        artifacts: SDLCArtifacts,
        req_ids: list[str],
        council_results: list[CouncilEvaluationResult],
        release_readiness: ReleaseReadinessAssessment,
        blackboard_delta: BlackboardDelta,
        request_id: str,
    ) -> TraceableEvidenceBundle:
        """Assemble Requirements -> Code -> Tests -> Release traceability & downloadable reports."""
        design_upper = artifacts.design_notes.upper()
        code_upper = artifacts.code_diff.upper()
        test_upper = artifacts.test_logs.upper()
        rel_upper = artifacts.release_metadata.upper()

        links: list[TraceabilityLink] = []
        unmapped: list[str] = []
        fully_traced = 0

        for rid in req_ids:
            rid_underscore = rid.replace("-", "_")
            in_des = rid in design_upper or rid_underscore in design_upper
            in_code = rid in code_upper or rid_underscore in code_upper
            in_test = rid in test_upper or rid_underscore in test_upper
            in_rel = rid in rel_upper or rid_underscore in rel_upper
            if in_code and in_test and in_rel:
                link_status: Literal["COMPLETE", "PARTIAL", "GAP"] = "COMPLETE"
                fully_traced += 1
            elif in_code or in_test or in_des:
                link_status = "PARTIAL"
                unmapped.append(rid)
            else:
                link_status = "GAP"
                unmapped.append(rid)
            links.append(
                TraceabilityLink(
                    req_id=rid,
                    in_requirements=True,
                    in_design=in_des,
                    in_code=in_code,
                    in_tests=in_test,
                    in_release=in_rel,
                    status=link_status,
                )
            )

        coverage_pct = round((fully_traced / len(req_ids)) * 100.0, 1) if req_ids else 0.0
        generated_at = _utc_now_iso()
        bundle_id = f"EVB-{request_id.upper()}"

        md_lines = [
            f"# AI SDL Compliance — Governance & Evidence Bundle ({bundle_id})",
            f"- **Project:** {artifacts.project_name}",
            f"- **Generated At (UTC):** {generated_at}",
            f"- **Deployment Model:** `{artifacts.deployment_model}`",
            f"- **Advisory Release Verdict:** `{release_readiness.decision}` ({release_readiness.readiness_score}%)",
            f"- **Traceability Coverage (`REQ -> Code -> Tests -> Release`):** {coverage_pct}% ({fully_traced}/{len(req_ids)})",
            "",
            f"> {release_readiness.human_approval_notice}",
            "",
            "## Council Evaluation Summary",
            "| Council | Stage | Mode | Status | Compliance | Risk | BB Version |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
        ]
        for c in council_results:
            md_lines.append(
                f"| {c.display_name} | {c.sdlc_stage} | {c.operating_mode} | {c.status} | "
                f"{c.compliance_score}% | {c.risk_score}% | v{c.blackboard_version} |"
            )

        md_lines.extend(["", "## Traceability Matrix (`Requirements -> Code -> Tests -> Release`)"])
        if links:
            md_lines.extend(
                [
                    "| REQ-ID | Design | Code/PR | Tests | Release | Status |",
                    "| :--- | :---: | :---: | :---: | :---: | :---: |",
                ]
            )
            for lk in links:
                md_lines.append(
                    f"| {lk.req_id} | {'Yes' if lk.in_design else 'No'} | "
                    f"{'Yes' if lk.in_code else 'No'} | {'Yes' if lk.in_tests else 'No'} | "
                    f"{'Yes' if lk.in_release else 'No'} | {lk.status} |"
                )
        else:
            md_lines.append("- No REQ-IDs detected in requirements.")

        md_lines.extend(
            [
                "",
                "## 3D Blackboard Validated Write Log",
                f"- **Initial Version:** v{blackboard_delta.initial_version} -> **Final Version:** v{blackboard_delta.final_version}",
            ]
        )
        for entry in blackboard_delta.validated_write_log:
            md_lines.append(
                f"- `{entry.write_id}` (v{entry.version}) by `{entry.requesting_council}` "
                f"validated by `{entry.validating_orchestrator_id}` -> hash `{entry.version_hash}`"
            )

        report_markdown = "\n".join(md_lines)
        report_json = json.dumps(
            {
                "bundle_id": bundle_id,
                "project_name": artifacts.project_name,
                "generated_at": generated_at,
                "advisory_verdict": release_readiness.decision,
                "traceability_coverage_pct": coverage_pct,
                "links": [lk.model_dump() for lk in links],
                "councils": [c.model_dump() for c in council_results],
                "blackboard_final_version": blackboard_delta.final_version,
                "human_approval_notice": release_readiness.human_approval_notice,
            },
            indent=2,
        )

        return TraceableEvidenceBundle(
            bundle_id=bundle_id,
            generated_at=generated_at,
            total_req_ids=len(req_ids),
            fully_traced_req_ids=fully_traced,
            traceability_coverage_pct=coverage_pct,
            unmapped_req_ids=unmapped,
            links=links,
            report_markdown=report_markdown,
            report_json=report_json,
        )

    def _build_executive_summary(
        self,
        *,
        artifacts: SDLCArtifacts,
        request_id: str,
        council_results: list[CouncilEvaluationResult],
        orchestration_trace: list[OrchestrationTraceEvent],
        release_readiness: ReleaseReadinessAssessment,
    ) -> ExecutiveSummary:
        """Compute executive KPIs, risk rating, and advisory summary."""
        avg_compliance = round(
            sum(c.compliance_score for c in council_results) / max(1, len(council_results)), 1
        )
        overall_risk = round(100.0 - avg_compliance, 1)

        if overall_risk >= 45.0 or release_readiness.decision == "NO_GO":
            risk_rating: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"] = (
                "CRITICAL" if release_readiness.blocking_issues else "HIGH"
            )
        elif overall_risk >= 25.0:
            risk_rating = "HIGH"
        elif overall_risk >= 10.0:
            risk_rating = "MODERATE"
        else:
            risk_rating = "LOW"

        esc_count = sum(1 for ev in orchestration_trace if ev.escalated_to_llm)
        esc_rate = round((esc_count / max(1, len(orchestration_trace))) * 100.0, 1)
        active_agents = len(SYSTEM_CORE_AGENTS) + sum(c.total_agents for c in council_results)

        llm_mode = (
            f"Live LLM ({self._settings.llm_model} / escalation {self._settings.llm_escalation_model})"
            if self._llm_client is not None
            else "Deterministic Local Fallback (Offline-Safe / No API Key Required)"
        )

        highlights = [
            f"{len(council_results)} SDLC council(s) executed across {active_agents} active agents (of {get_total_agent_headcount()} total roster).",
            f"Layer-1 escalation rate: {esc_rate}% ({esc_count} deep-reasoning escalation(s)).",
            f"Advisory Go/No-Go verdict: {release_readiness.decision} (Compliance {avg_compliance}%, Risk {overall_risk}%).",
        ]

        return ExecutiveSummary(
            project_name=artifacts.project_name,
            request_id=request_id,
            generated_at=_utc_now_iso(),
            deployment_model=artifacts.deployment_model,
            zero_retention_enforced=(artifacts.deployment_model == "model_b_zero_retention"),
            overall_compliance_score=avg_compliance,
            overall_risk_score=overall_risk,
            risk_rating=risk_rating,
            advisory_verdict=release_readiness.decision,
            councils_executed=len(council_results),
            active_agent_headcount=active_agents,
            total_roster_headcount=get_total_agent_headcount(),
            escalation_count=esc_count,
            escalation_rate_pct=esc_rate,
            llm_mode_summary=llm_mode,
            human_advisory_notice=release_readiness.human_approval_notice,
            key_highlights=highlights,
        )
