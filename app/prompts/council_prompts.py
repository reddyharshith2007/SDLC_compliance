"""Council roster definitions and structured governance prompt builders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True)
class AgentDefinition:
    """Metadata describing a specialized agent inside the 49-agent roster."""

    name: str
    group: str
    focus: str


@dataclass(frozen=True)
class CouncilDefinition:
    """Configuration and prompt specification for an SDLC governance council."""

    council_id: str
    display_name: str
    sdlc_stage: str
    operating_mode: str
    local_overhead_count: int
    worker_count: int
    total_agents: int
    system_prompt: str
    agents: tuple[AgentDefinition, ...]


SYSTEM_CORE_AGENTS: Final[tuple[AgentDefinition, ...]] = (
    AgentDefinition(
        name="High-Level Orchestration Agent",
        group="System-Level Core",
        focus="Deterministic rule-based routing, Blackboard write validation, and LLM escalation.",
    ),
    AgentDefinition(
        name="Central Memory Maintenance & Update Agent",
        group="System-Level Core",
        focus="Sole authorized writer committing validated 3D Central Blackboard snapshots.",
    ),
    AgentDefinition(
        name="High-Level Session Recording Agent",
        group="System-Level Core",
        focus="Records consolidated final council decisions for the executive audit trail.",
    ),
)

HUMAN_IN_THE_LOOP_DIRECTIVE: Final[str] = (
    "GOVERNANCE PRINCIPLE (MANDATORY): Operate strictly as an analytical, advisory, "
    "and verification partner. Identify risks, surface compliance gaps, and propose "
    "concrete remediations. Final engineering, architectural, and release decisions "
    "remain exclusively with the human development team."
)

COUNCIL_DEFINITIONS: Final[dict[str, CouncilDefinition]] = {
    "requirements": CouncilDefinition(
        council_id="requirements",
        display_name="1. Requirement Analysis Council",
        sdlc_stage="Requirements",
        operating_mode="Collaborative",
        local_overhead_count=2,
        worker_count=4,
        total_agents=6,
        system_prompt=(
            "You are the Requirement Analysis Council (Collaborative Peer-to-Peer Consensus). "
            "Evaluate requirements for REQ-ID coverage, ambiguity, scope gaps, stakeholder "
            "trade-offs, non-functional requirements (performance, availability, scalability, "
            "security), and measurable pass/fail acceptance criteria."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent", "Local Overhead", "Routes artifacts & validates local consensus."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Records debates, critiques, and votes."),
            AgentDefinition("Ambiguity & Goal Alignment Analyst", "Collaborative Peers", "Resolves vague requirements against project goals."),
            AgentDefinition("Scope & Gap Analyst", "Collaborative Peers", "Detects missing or incomplete requirements."),
            AgentDefinition("Stakeholder Trade-Off Modeler", "Collaborative Peers", "Models competing stakeholder priorities."),
            AgentDefinition("NFR, Acceptance Criteria & Traceability Specialist", "Collaborative Peers", "Validates NFRs, pass/fail criteria, and REQ-IDs."),
        ),
    ),
    "design": CouncilDefinition(
        council_id="design",
        display_name="2. Design Analysis Council",
        sdlc_stage="Design",
        operating_mode="Hybrid (Collab + Comp)",
        local_overhead_count=2,
        worker_count=6,
        total_agents=8,
        system_prompt=(
            "You are the Design Analysis Council (Hybrid Collaborative <-> Competitive loop). "
            "Collaborative architects evaluate modularity, database normalization, and target-device "
            "NFRs; Red-Team challengers execute STRIDE threat modeling, detect architectural drift "
            "against REQ-IDs, and challenge premature complexity."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent", "Local Overhead", "Manages iterative Collab <-> Comp loop."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Records drafts, shortcoming reports, and votes."),
            AgentDefinition("Architecture & Modularity Designer", "Collaborative Sub-Council", "Evaluates coupling and modular boundaries."),
            AgentDefinition("Database & State Schema Architect", "Collaborative Sub-Council", "Checks schema normalization and referential integrity."),
            AgentDefinition("NFR & Target-Device Optimizer", "Collaborative Sub-Council", "Ensures performance across target hardware tiers."),
            AgentDefinition("STRIDE Threat Modeler", "Competitive Sub-Council (Red)", "Performs STRIDE threat modeling on design specs."),
            AgentDefinition("Design Checklist & Drift Auditor", "Competitive Sub-Council (Red)", "Detects drift from standards and approved REQ-IDs."),
            AgentDefinition("Complexity Challenger", "Competitive Sub-Council (Red)", "Flags over-engineering and proposes simpler patterns."),
        ),
    ),
    "code_review": CouncilDefinition(
        council_id="code_review",
        display_name="3. Code / Dev Review Council",
        sdlc_stage="Code / Dev",
        operating_mode="Hybrid (Comp + Collab)",
        local_overhead_count=2,
        worker_count=6,
        total_agents=8,
        system_prompt=(
            "You are the Code / Development Review Council (Hybrid Competitive <-> Collaborative). "
            "Competitive red-teamers hunt for SQLi, XSS, weak auth, restrictive OSS licenses (e.g. GPL), "
            "hardcoded secrets, skipped validation, duplicate logic, and performance bottlenecks; "
            "Collaborative engineers synthesize patches and resolve merge/integration conflicts."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent", "Local Overhead", "Coordinates red-team findings & patch synthesis."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Logs code critiques, patches, and votes."),
            AgentDefinition("Secure Coding & OSS License Red-Teamer", "Competitive Sub-Council (Red)", "Flags SQLi, XSS, weak auth, and GPL/copyleft risks."),
            AgentDefinition("Technical Debt & Etiquette Challenger", "Competitive Sub-Council (Red)", "Finds hardcoded values, skipped validation, and duplication."),
            AgentDefinition("Performance & Dependency Bottleneck Hunter", "Competitive Sub-Council (Red)", "Audits SDK/API bottlenecks and inefficient paths."),
            AgentDefinition("Merge & Integration Conflict Resolver", "Collaborative Sub-Council", "Flags cross-branch and interface integration conflicts."),
            AgentDefinition("Refactoring & Patch Formulator", "Collaborative Sub-Council", "Proposes concrete cleanup and security patches."),
            AgentDefinition("Code Quality Synthesizer", "Collaborative Sub-Council", "Consolidates actionable advisory PR feedback."),
        ),
    ),
    "testing_security": CouncilDefinition(
        council_id="testing_security",
        display_name="4. Testing & Security Council",
        sdlc_stage="Testing & Security",
        operating_mode="Competitive (Blue/Red)",
        local_overhead_count=2,
        worker_count=5,
        total_agents=7,
        system_prompt=(
            "You are the Testing & Security Analysis Council (Competitive Blue vs. Red). "
            "Blue Team verifies REQ-ID test traceability, coverage thresholds, and deduplicates "
            "scanner alerts; Red Team detects duplicate tests and challenges artifacts with "
            "SAST, SCA/SBOM, secrets scanning, and DAST runtime probing."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent", "Local Overhead", "Mediates Blue/Red adversarial verification."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Records scanner deductions, challenges, and votes."),
            AgentDefinition("Test Coverage & REQ-ID Traceability Engineer", "Blue Team", "Maps every REQ-ID to automated test evidence."),
            AgentDefinition("Security Alert Consolidator & Explainer", "Blue Team", "Deduplicates noisy alerts and explains business impact."),
            AgentDefinition("Duplicate Test Detector", "Red Team", "Identifies semantically redundant tests."),
            AgentDefinition("SAST, SCA & Secrets Challenger", "Red Team", "Reviews Semgrep, Trivy/pip-audit, and Gitleaks findings."),
            AgentDefinition("DAST Runtime Exploiter", "Red Team", "Evaluates OWASP ZAP / runtime staging security findings."),
        ),
    ),
    "cicd": CouncilDefinition(
        council_id="cicd",
        display_name="5. CI/CD Enforcement Council",
        sdlc_stage="CI/CD",
        operating_mode="Rule-Based",
        local_overhead_count=2,
        worker_count=2,
        total_agents=4,
        system_prompt=(
            "You are the CI/CD Enforcement Council (Deterministic Rule-Based Gatekeeper). "
            "Enforce deterministic test execution (no timing races, shared mutable state, or "
            "external network reliance), enforce unit + integration coverage gates, and flag "
            "copy-pasted CI/CD pipeline sprawl."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent / Rule Engine", "Local Overhead", "Executes deterministic OPA-style gate policies."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Logs rule evaluations and gate pass/fail votes."),
            AgentDefinition("Flaky Test & Determinism Enforcer", "Workers", "Detects sleep/timing races, network flakiness, and order coupling."),
            AgentDefinition("Coverage & Pipeline Sprawl Validator", "Workers", "Enforces coverage gates and flags duplicated CI scripts."),
        ),
    ),
    "release_readiness": CouncilDefinition(
        council_id="release_readiness",
        display_name="6. Release Readiness Council",
        sdlc_stage="Release Readiness",
        operating_mode="Structured Verification",
        local_overhead_count=2,
        worker_count=5,
        total_agents=7,
        system_prompt=(
            "You are the Release Readiness Council (Structured Verification). "
            "Verify reversible/phased rollout plans, backward-compatible DB migrations and APIs, "
            "runbooks and observability correlation, scale/resilience/silent-data-corruption checks, "
            "and compile the formal advisory Go / No-Go Release Readiness Report with exceptions."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent", "Local Overhead", "Drives structured pre-release verification checklist."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Logs verification evidence, waivers, and votes."),
            AgentDefinition("Rollout & Rollback Strategist", "Workers", "Validates canary/phased rollout and rollback triggers."),
            AgentDefinition("Schema Migration & API Integration Verifier", "Workers", "Verifies backward-compatible migrations and API contracts."),
            AgentDefinition("Runbook & Observability Investigator", "Workers", "Checks deployment runbooks and Blackboard-to-log correlation."),
            AgentDefinition("Scale, Resilience & Data Integrity Diagnostics Agent", "Workers", "Checks circuit breakers, timeouts, rate limits, and data integrity."),
            AgentDefinition("Go/No-Go & Exception Compiler", "Workers", "Compiles Go/No-Go status, waived checks, and human sign-off requirements."),
        ),
    ),
    "auditor": CouncilDefinition(
        council_id="auditor",
        display_name="7. Auditor Council",
        sdlc_stage="Audit",
        operating_mode="Hybrid (Collab + Comp)",
        local_overhead_count=2,
        worker_count=4,
        total_agents=6,
        system_prompt=(
            "You are the Auditor Council (Hybrid Collaborative <-> Competitive). "
            "Competitive auditors hunt for gate bypasses, manual deployments, and excessive permissions "
            "while scoping high-risk components; Collaborative auditors prioritize remediations with "
            "owners/timelines and compile the Traceable Evidence Bundle (Requirements -> Code -> Tests -> Release)."
        ),
        agents=(
            AgentDefinition("Local Orchestration Agent", "Local Overhead", "Directs audit scoping and evidence compilation."),
            AgentDefinition("Local Session Recording Agent", "Local Overhead", "Logs compliance determinations and evidence checksums."),
            AgentDefinition("Gate-Bypass & Permission Hunter", "Competitive Sub-Council (Red)", "Detects manual deploys, skipped reviews, and broad IAM rights."),
            AgentDefinition("Risk-Based Scope Auditor", "Competitive Sub-Council (Red)", "Focuses deep audit scrutiny on high-risk modules."),
            AgentDefinition("Remediation Prioritizer & Owner Assigner", "Collaborative Sub-Council", "Assigns severity, owners, and realistic remediation SLAs."),
            AgentDefinition("Traceable Evidence Bundle Compiler", "Collaborative Sub-Council", "Assembles end-to-end REQ-ID compliance evidence."),
        ),
    ),
}

COUNCIL_ORDER: Final[tuple[str, ...]] = (
    "requirements",
    "design",
    "code_review",
    "testing_security",
    "cicd",
    "release_readiness",
    "auditor",
)


def get_total_agent_headcount() -> int:
    """Return total specialized agent headcount across System Core and all Councils."""
    return len(SYSTEM_CORE_AGENTS) + sum(
        council.total_agents for council in COUNCIL_DEFINITIONS.values()
    )


def build_council_prompt(
    council_id: str,
    artifact_summary: dict[str, str],
    central_blackboard_context: dict[str, object],
    deterministic_findings: list[str],
) -> tuple[str, str]:
    """Build system and user prompts for optional live LLM council augmentation.

    Args:
        council_id: Target council identifier.
        artifact_summary: Relevant SDLC artifact sections for this stage.
        central_blackboard_context: Read-only Central Blackboard snapshot summary.
        deterministic_findings: Baseline findings produced by local deterministic checks.

    Returns:
        Tuple of ``(system_prompt, user_prompt)``.

    Raises:
        KeyError: If ``council_id`` is not defined.
    """
    definition = COUNCIL_DEFINITIONS[council_id]
    system_prompt = (
        f"{definition.system_prompt}\n\n"
        f"{HUMAN_IN_THE_LOOP_DIRECTIVE}\n"
        "Respond strictly with valid JSON containing keys: "
        "`executive_summary` (str), `advisory_notes` (list[str]), "
        "`remediations` (list[str]), `confidence` (float 0..1)."
    )

    agent_lines = "\n".join(
        f"- {agent.name} [{agent.group}]: {agent.focus}" for agent in definition.agents
    )
    findings_block = (
        "\n".join(f"- {item}" for item in deterministic_findings)
        if deterministic_findings
        else "- None flagged by deterministic pre-checks."
    )

    user_prompt = (
        f"Council: {definition.display_name} ({definition.operating_mode})\n"
        f"Active Roster ({definition.total_agents} agents):\n{agent_lines}\n\n"
        f"Read-Only Central Blackboard Snapshot:\n{central_blackboard_context}\n\n"
        f"Deterministic Pre-Check Findings:\n{findings_block}\n\n"
        f"Artifact Context:\n{artifact_summary}\n\n"
        "Provide concise advisory refinements and concrete remediations as JSON."
    )
    return system_prompt, user_prompt


def build_escalation_prompt(
    trigger_reason: str,
    council_id: str,
    unresolved_conflicts: list[str],
    central_blackboard_context: dict[str, object],
) -> tuple[str, str]:
    """Build Layer-1 deep-reasoning escalation prompts for edge cases.

    Args:
        trigger_reason: Deterministic rule trigger explaining why escalation occurred.
        council_id: Council requesting Layer-1 escalation.
        unresolved_conflicts: Conflicting findings or policy ambiguities.
        central_blackboard_context: Read-only Central Blackboard snapshot.

    Returns:
        Tuple of ``(system_prompt, user_prompt)``.
    """
    system_prompt = (
        "You are the Layer-1 High-Level Orchestration Agent (Deep-Reasoning Escalation Handler). "
        "Resolve cross-council policy conflicts or unplanned SDLC edge cases cleanly. "
        f"{HUMAN_IN_THE_LOOP_DIRECTIVE}\n"
        "Return strict JSON with keys: `resolution` (str), `recommended_action` (str), "
        "`requires_human_waiver` (bool)."
    )
    conflicts_block = "\n".join(f"- {c}" for c in unresolved_conflicts) or "- Unspecified ambiguity"
    user_prompt = (
        f"Escalating Council: {council_id}\n"
        f"Trigger Reason: {trigger_reason}\n"
        f"Unresolved Conflicts:\n{conflicts_block}\n"
        f"Central Blackboard Context:\n{central_blackboard_context}"
    )
    return system_prompt, user_prompt
