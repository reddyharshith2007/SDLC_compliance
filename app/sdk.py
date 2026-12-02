"""High-level Python SDK client for AI SDL Compliance governance workflows."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from app.config.settings import ConfigurationError, Settings, get_settings
from app.prompts.council_prompts import (
    COUNCIL_DEFINITIONS,
    COUNCIL_ORDER,
    SYSTEM_CORE_AGENTS,
    CouncilDefinition,
    get_total_agent_headcount,
)
from app.services.compliance_service import (
    SAMPLE_ARTIFACT_PROFILES,
    ArtifactValidationError,
    BlackboardWriteError,
    ComplianceServiceError,
    GovernanceReport,
    LLMClientProtocol,
    LLMGatewayError,
    OpenAICompatibleLLMClient,
    OrchestrationError,
    SDLCArtifacts,
    SDLCComplianceService,
)
from app.utils.logging_config import configure_logging, get_logger

logger = get_logger(__name__)


def _resolve_council_id(stage_or_council: str) -> str:
    """Resolve a council ID or human-readable SDLC stage name to a canonical council ID."""
    cleaned = stage_or_council.strip().lower()
    if cleaned in COUNCIL_DEFINITIONS:
        return cleaned

    for cid, definition in COUNCIL_DEFINITIONS.items():
        if definition.sdlc_stage.lower() == cleaned or definition.display_name.lower() == cleaned:
            return cid

    valid = ", ".join(COUNCIL_ORDER)
    raise ArtifactValidationError(
        f"Unknown SDLC council or stage {stage_or_council!r}. Valid council IDs: {valid}."
    )


def _read_optional_artifact_file(path: str | Path | None, label: str) -> str:
    """Safely read an artifact text file from disk if provided."""
    if path is None:
        return ""
    file_path = Path(path)
    if not file_path.is_file():
        raise ArtifactValidationError(f"{label} file not found: {file_path}")
    try:
        return file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ArtifactValidationError(f"Failed to read {label} file {file_path}: {exc}") from exc


class ComplianceClient:
    """Primary Python SDK entrypoint for Multi-Agent SDLC Compliance Governance.

    Example:
        ```python
        from ai_sdl_compliance import ComplianceClient

        client = ComplianceClient()
        report = client.evaluate(
            project_name="Checkout Service",
            requirements="REQ-001: Validate idempotency keys; P99 <= 200ms.",
            code_diff="def pay(key): return db.execute('SELECT 1 WHERE k=%s', (key,))",
            test_logs="pytest: 12 passed, 0 failed | coverage: 88.0% | test_req_001 PASSED",
            release_metadata="Canary 10% -> 100%, rollback ready, runbook: docs/runbook.md",
        )
        print(report.release_readiness.decision)
        ```
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        env_file: str | Path | None = None,
        llm_client: LLMClientProtocol | None = None,
        configure_logs: bool = True,
    ) -> None:
        """Initialize the SDK client with environment or explicit settings.

        Args:
            settings: Optional pre-built ``Settings`` instance.
            env_file: Optional path to a `.env` file when loading settings from env.
            llm_client: Optional custom or mocked ``LLMClientProtocol`` implementation.
            configure_logs: Whether to initialize structured redacted logging on creation.

        Raises:
            ConfigurationError: If environment configuration is invalid.
        """
        if settings is not None:
            self._settings = settings
        elif env_file is not None:
            self._settings = Settings.from_env(env_file=env_file)
        else:
            self._settings = get_settings()

        if configure_logs:
            configure_logging(
                level=self._settings.log_level,
                log_json=self._settings.log_json,
            )

        self._service = SDLCComplianceService(
            settings=self._settings,
            llm_client=llm_client,
        )

    @property
    def settings(self) -> Settings:
        """Return active immutable SDK configuration settings."""
        return self._settings

    def list_samples(self) -> list[str]:
        """Return names of built-in sample SDLC artifact profiles."""
        return list(SAMPLE_ARTIFACT_PROFILES.keys())

    def list_councils(self) -> list[CouncilDefinition]:
        """Return ordered metadata definitions for all 7 SDLC governance councils."""
        return [COUNCIL_DEFINITIONS[cid] for cid in COUNCIL_ORDER]

    def get_roster_summary(self) -> dict[str, Any]:
        """Return agent headcount and operating-mode summary for the 49-agent roster."""
        return {
            "total_agents": get_total_agent_headcount(),
            "system_core_agents": [a.name for a in SYSTEM_CORE_AGENTS],
            "councils": [
                {
                    "council_id": COUNCIL_DEFINITIONS[cid].council_id,
                    "display_name": COUNCIL_DEFINITIONS[cid].display_name,
                    "sdlc_stage": COUNCIL_DEFINITIONS[cid].sdlc_stage,
                    "operating_mode": COUNCIL_DEFINITIONS[cid].operating_mode,
                    "total_agents": COUNCIL_DEFINITIONS[cid].total_agents,
                }
                for cid in COUNCIL_ORDER
            ],
        }

    def evaluate(
        self,
        artifacts: SDLCArtifacts | None = None,
        *,
        project_name: str = "Enterprise SDLC Service",
        requirements: str = "",
        design_notes: str = "",
        code_diff: str = "",
        test_logs: str = "",
        release_metadata: str = "",
        councils: Sequence[str] | None = None,
        deployment_model: str | None = None,
        waivers_requested: Sequence[str] | None = None,
        retention_overrides: dict[str, int] | None = None,
    ) -> GovernanceReport:
        """Execute the SDLC compliance & governance workflow.

        Accepts either a pre-constructed ``SDLCArtifacts`` object or keyword
        arguments representing individual SDLC artifacts and options.

        Args:
            artifacts: Optional complete ``SDLCArtifacts`` payload.
            project_name: Project or service identifier.
            requirements: Requirements specification text (with ``REQ-ID``s).
            design_notes: Architecture, schema, and threat-model notes.
            code_diff: Source code or pull request diff.
            test_logs: Test execution and security scanner logs.
            release_metadata: Rollout plan, DB migration, and runbook metadata.
            councils: Optional subset of council IDs or stage names to run.
            deployment_model: ``model_a_onprem`` or ``model_b_zero_retention``.
            waivers_requested: Optional list of requested policy exceptions/waivers.
            retention_overrides: Optional per-council 3D Blackboard retention depths.

        Returns:
            Complete ``GovernanceReport`` with executive summary, orchestration trace,
            council evaluations, 3D Blackboard delta, two-tier session logs, Go/No-Go
            release readiness, and traceable evidence bundle.

        Raises:
            ArtifactValidationError: On invalid artifact inputs or council names.
            ComplianceServiceError: On governance execution errors.
        """
        if artifacts is None:
            resolved_councils = (
                [_resolve_council_id(c) for c in councils]
                if councils is not None
                else list(COUNCIL_ORDER)
            )
            try:
                artifacts = SDLCArtifacts(
                    project_name=project_name,
                    requirements=requirements,
                    design_notes=design_notes,
                    code_diff=code_diff,
                    test_logs=test_logs,
                    release_metadata=release_metadata,
                    selected_councils=resolved_councils,
                    deployment_model=deployment_model or self._settings.deployment_model,
                    waivers_requested=list(waivers_requested or []),
                    retention_overrides=dict(retention_overrides or {}),
                )
            except ValueError as exc:
                raise ArtifactValidationError(str(exc)) from exc

        return self._service.run_governance_workflow(artifacts)

    def evaluate_stage(
        self,
        stage_or_council: str,
        *,
        project_name: str = "Enterprise SDLC Service",
        requirements: str = "",
        design_notes: str = "",
        code_diff: str = "",
        test_logs: str = "",
        release_metadata: str = "",
        deployment_model: str | None = None,
        waivers_requested: Sequence[str] | None = None,
        retention_overrides: dict[str, int] | None = None,
    ) -> GovernanceReport:
        """Evaluate a single SDLC stage or council by ID or stage name."""
        council_id = _resolve_council_id(stage_or_council)
        return self.evaluate(
            project_name=project_name,
            requirements=requirements,
            design_notes=design_notes,
            code_diff=code_diff,
            test_logs=test_logs,
            release_metadata=release_metadata,
            councils=[council_id],
            deployment_model=deployment_model,
            waivers_requested=waivers_requested,
            retention_overrides=retention_overrides,
        )

    def evaluate_from_files(
        self,
        *,
        project_name: str = "Enterprise SDLC Service",
        requirements_path: str | Path | None = None,
        design_path: str | Path | None = None,
        code_diff_path: str | Path | None = None,
        test_logs_path: str | Path | None = None,
        release_metadata_path: str | Path | None = None,
        councils: Sequence[str] | None = None,
        deployment_model: str | None = None,
        waivers_requested: Sequence[str] | None = None,
        retention_overrides: dict[str, int] | None = None,
    ) -> GovernanceReport:
        """Load SDLC artifacts from disk paths and run the governance workflow."""
        return self.evaluate(
            project_name=project_name,
            requirements=_read_optional_artifact_file(requirements_path, "Requirements"),
            design_notes=_read_optional_artifact_file(design_path, "Design"),
            code_diff=_read_optional_artifact_file(code_diff_path, "Code Diff"),
            test_logs=_read_optional_artifact_file(test_logs_path, "Test Logs"),
            release_metadata=_read_optional_artifact_file(
                release_metadata_path, "Release Metadata"
            ),
            councils=councils,
            deployment_model=deployment_model,
            waivers_requested=waivers_requested,
            retention_overrides=retention_overrides,
        )

    def evaluate_sample(
        self,
        profile_name: str,
        *,
        councils: Sequence[str] | None = None,
        deployment_model: str | None = None,
        retention_overrides: dict[str, int] | None = None,
    ) -> GovernanceReport:
        """Execute governance against one of the built-in sample SDLC profiles."""
        if profile_name not in SAMPLE_ARTIFACT_PROFILES:
            available = ", ".join(SAMPLE_ARTIFACT_PROFILES.keys())
            raise ArtifactValidationError(
                f"Unknown sample profile {profile_name!r}. Available profiles: {available}"
            )
        profile = SAMPLE_ARTIFACT_PROFILES[profile_name]
        return self.evaluate(
            project_name=profile["project_name"],
            requirements=profile["requirements"],
            design_notes=profile["design_notes"],
            code_diff=profile["code_diff"],
            test_logs=profile["test_logs"],
            release_metadata=profile["release_metadata"],
            councils=councils,
            deployment_model=deployment_model or profile["deployment_model"],
            waivers_requested=profile["waivers_requested"],
            retention_overrides=retention_overrides,
        )

    def export_report(
        self,
        report: GovernanceReport,
        output_dir: str | Path,
        *,
        base_name: str | None = None,
    ) -> dict[str, Path]:
        """Write Traceable Evidence Bundle Markdown and JSON reports to disk.

        Args:
            report: Completed ``GovernanceReport``.
            output_dir: Directory where report files will be written.
            base_name: Optional filename stem (defaults to bundle ID).

        Returns:
            Dictionary mapping ``"markdown"`` and ``"json"`` to written file paths.
        """
        target_dir = Path(output_dir)
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            stem = (base_name or report.evidence_bundle.bundle_id.lower()).strip()
            md_path = target_dir / f"{stem}.md"
            json_path = target_dir / f"{stem}.json"
            md_path.write_text(report.evidence_bundle.report_markdown, encoding="utf-8")
            json_path.write_text(report.evidence_bundle.report_json, encoding="utf-8")
        except OSError as exc:
            raise ComplianceServiceError(
                f"Failed to export evidence bundle to {target_dir}: {exc}"
            ) from exc

        logger.info(
            "Exported governance evidence bundle",
            extra={"bundle_id": report.evidence_bundle.bundle_id, "output_dir": str(target_dir)},
        )
        return {"markdown": md_path, "json": json_path}


__all__ = [
    "ArtifactValidationError",
    "BlackboardWriteError",
    "COUNCIL_DEFINITIONS",
    "COUNCIL_ORDER",
    "ComplianceClient",
    "ComplianceServiceError",
    "ConfigurationError",
    "CouncilDefinition",
    "GovernanceReport",
    "LLMClientProtocol",
    "LLMGatewayError",
    "OpenAICompatibleLLMClient",
    "OrchestrationError",
    "SAMPLE_ARTIFACT_PROFILES",
    "SDLCArtifacts",
    "SDLCComplianceService",
    "Settings",
]
