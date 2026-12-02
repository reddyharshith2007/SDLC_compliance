"""Unit and integration tests for AI SDL Compliance."""

from __future__ import annotations

import io
import json
import logging
import os
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from ai_sdl_compliance import ComplianceClient
from app.config.settings import ConfigurationError, Settings, mask_secret
from app.main import main as cli_main
from app.prompts.council_prompts import COUNCIL_ORDER, get_total_agent_headcount
from app.services.compliance_service import (
    SAMPLE_ARTIFACT_PROFILES,
    ArtifactValidationError,
    BlackboardManager,
    BlackboardWriteError,
    LLMGatewayError,
    SDLCArtifacts,
    SDLCComplianceService,
)
from app.utils.logging_config import SensitiveDataFilter, redact_sensitive_text


class _FailingMockLLMClient:
    """Mock LLM client that always fails to verify safe deterministic fallback."""

    def generate_json(self, **kwargs: object) -> dict[str, object]:
        raise LLMGatewayError("Simulated LLM outage")


class _WorkingMockLLMClient:
    """Mock LLM client returning deterministic structured JSON."""

    def generate_json(self, **kwargs: object) -> dict[str, object]:
        return {
            "executive_summary": "Mocked LLM augmented advisory note.",
            "remediations": ["Mocked LLM remediation suggestion."],
            "resolution": "Mocked Layer-1 escalation guidance.",
            "confidence": 0.91,
        }


class ComplianceApplicationTests(unittest.TestCase):
    """Test suite verifying settings, redaction, 3D Blackboard, and governance workflow."""

    def test_total_agent_headcount_matches_prd(self) -> None:
        self.assertEqual(get_total_agent_headcount(), 49)

    def test_secret_redaction_and_masking(self) -> None:
        raw = "Authorization: Bearer super_secret_token_12345 and sk-abcdefghijklmnop"
        redacted = redact_sensitive_text(raw)
        self.assertNotIn("super_secret_token_12345", redacted)
        self.assertNotIn("sk-abcdefghijklmnop", redacted)
        self.assertEqual(mask_secret(""), "Not Set (Offline Deterministic Mode)")
        self.assertNotIn("secretvalue", mask_secret("sk-mysecretvalue99"))

    def test_sensitive_filter_redacts_payload_extra_fields(self) -> None:
        log_filter = SensitiveDataFilter()
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Processing key sk-1234567890abcdef",
            args=(),
            exc_info=None,
        )
        record.code_diff = "STRIPE_API_KEY = 'sk-live-secret'"
        record.api_key = "secret-xyz"
        log_filter.filter(record)
        self.assertNotIn("sk-1234567890abcdef", record.msg)
        self.assertEqual(record.code_diff, "[REDACTED]")
        self.assertEqual(record.api_key, "[REDACTED]")

    def test_settings_from_env_validation(self) -> None:
        with TemporaryDirectory() as tmpdir:
            env_file = Path(tmpdir) / ".env"
            env_file.write_text(
                "APP_NAME=Test Compliance\nRETENTION_AUDITOR=14\n",
                encoding="utf-8",
            )
            old_val = os.environ.pop("RETENTION_AUDITOR", None)
            try:
                settings = Settings.from_env(env_file=env_file)
                self.assertEqual(settings.blackboard_retention_depths["auditor"], 14)
            finally:
                os.environ.pop("RETENTION_AUDITOR", None)
                if old_val is not None:
                    os.environ["RETENTION_AUDITOR"] = old_val

        with TemporaryDirectory() as tmpdir:
            bad_env = Path(tmpdir) / ".env"
            bad_env.write_text("DEPLOYMENT_MODEL=invalid_model\n", encoding="utf-8")
            old_dep = os.environ.pop("DEPLOYMENT_MODEL", None)
            try:
                with self.assertRaises(ConfigurationError):
                    Settings.from_env(env_file=bad_env)
            finally:
                os.environ.pop("DEPLOYMENT_MODEL", None)
                if old_dep is not None:
                    os.environ["DEPLOYMENT_MODEL"] = old_dep

    def test_blackboard_validated_write_and_retention(self) -> None:
        manager = BlackboardManager(retention_depths={cid: 2 for cid in COUNCIL_ORDER})
        with self.assertRaises(BlackboardWriteError):
            manager.submit_central_write(
                requesting_council="design",
                reason="Test unapproved write",
                delta_updates={"x": 1},
                orchestrator_approved=False,
            )

        for i in range(4):
            manager.append_council_snapshot("design", f"iter {i}", {"iter": i})

        delta = manager.build_delta()
        self.assertEqual(delta.retained_snapshots_per_council["design"], 2)
        self.assertEqual(delta.pruned_snapshots_per_council["design"], 2)

    def test_sample_profiles_end_to_end_deterministic(self) -> None:
        service = SDLCComplianceService(settings=Settings())

        clean_profile = SAMPLE_ARTIFACT_PROFILES["Auth Token Service v1.8 (Clean / Go)"]
        clean_report = service.run_governance_workflow(SDLCArtifacts(**clean_profile))
        self.assertEqual(clean_report.release_readiness.decision, "GO")
        self.assertEqual(clean_report.evidence_bundle.traceability_coverage_pct, 100.0)
        self.assertEqual(clean_report.blackboard_delta.final_version, 7)

        bad_profile = SAMPLE_ARTIFACT_PROFILES["Billing Hotfix v3.0.1 (Critical Blockers / No-Go)"]
        bad_report = service.run_governance_workflow(SDLCArtifacts(**bad_profile))
        self.assertEqual(bad_report.release_readiness.decision, "NO_GO")
        self.assertGreater(len(bad_report.release_readiness.blocking_issues), 0)
        self.assertGreater(bad_report.executive_summary.escalation_count, 0)

    def test_llm_fallback_and_mock_augmentation(self) -> None:
        profile = SAMPLE_ARTIFACT_PROFILES["Payment Gateway v2.4 (Conditional / Mixed Findings)"]
        artifacts = SDLCArtifacts(**profile)

        failing_svc = SDLCComplianceService(
            settings=Settings(),
            llm_client=_FailingMockLLMClient(),
        )
        fallback_report = failing_svc.run_governance_workflow(artifacts)
        self.assertTrue(
            all(c.execution_mode == "live_llm_fallback" for c in fallback_report.council_evaluations)
        )

        working_svc = SDLCComplianceService(
            settings=Settings(),
            llm_client=_WorkingMockLLMClient(),
        )
        aug_report = working_svc.run_governance_workflow(artifacts)
        self.assertTrue(
            all(c.execution_mode == "live_llm_augmented" for c in aug_report.council_evaluations)
        )

    def test_empty_artifacts_raises_validation_error(self) -> None:
        service = SDLCComplianceService(settings=Settings())
        with self.assertRaises(ArtifactValidationError):
            service.run_governance_workflow(SDLCArtifacts())

    def test_sdk_client_methods_and_stage_evaluation(self) -> None:
        client = ComplianceClient(settings=Settings(), configure_logs=False)
        self.assertEqual(len(client.list_councils()), 7)
        self.assertEqual(client.get_roster_summary()["total_agents"], 49)
        self.assertGreaterEqual(len(client.list_samples()), 3)

        stage_report = client.evaluate_stage(
            "Code / Dev",
            code_diff="API_KEY = 'sk-live-secret123456'",
        )
        self.assertEqual(len(stage_report.council_evaluations), 1)
        self.assertEqual(stage_report.council_evaluations[0].council_id, "code_review")
        self.assertEqual(stage_report.release_readiness.decision, "NO_GO")

        with self.assertRaises(ArtifactValidationError):
            client.evaluate_stage("nonexistent_stage", requirements="REQ-001")

    def test_sdk_evaluate_from_files_and_export_report(self) -> None:
        client = ComplianceClient(settings=Settings(), configure_logs=False)
        with TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            req_file = tmp_path / "req.md"
            code_file = tmp_path / "pr.diff"
            test_file = tmp_path / "test.log"
            rel_file = tmp_path / "rel.md"
            req_file.write_text("REQ-301: Must enforce TLS 1.3; NFR P99 <= 100ms; acceptance criteria: 0 plaintext.", encoding="utf-8")
            code_file.write_text("# REQ-301\ndef handler(): return True", encoding="utf-8")
            test_file.write_text("pytest: 10 passed, 0 failed | coverage: 90.0% | test_req_301 PASSED", encoding="utf-8")
            rel_file.write_text("REQ-301 | Canary 10% -> 100% rollback | runbook: docs/rb.md | timeout 1000ms", encoding="utf-8")

            report = client.evaluate_from_files(
                project_name="SDK File Test",
                requirements_path=req_file,
                code_diff_path=code_file,
                test_logs_path=test_file,
                release_metadata_path=rel_file,
            )
            self.assertEqual(report.evidence_bundle.traceability_coverage_pct, 100.0)

            exported = client.export_report(report, tmp_path / "out", base_name="bundle")
            self.assertTrue(exported["markdown"].is_file())
            self.assertTrue(exported["json"].is_file())
            parsed_json = json.loads(exported["json"].read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["project_name"], "SDK File Test")

    def test_cli_entrypoint_json_and_strict_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code_ok = cli_main(
                [
                    "--sample",
                    "Auth Token Service v1.8 (Clean / Go)",
                    "--format",
                    "json",
                    "--strict",
                ]
            )
        self.assertEqual(code_ok, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["release_readiness"]["decision"], "GO")

        buf_fail = io.StringIO()
        with redirect_stdout(buf_fail):
            code_strict = cli_main(
                [
                    "--sample",
                    "Billing Hotfix v3.0.1 (Critical Blockers / No-Go)",
                    "--strict",
                ]
            )
        self.assertEqual(code_strict, 2)


if __name__ == "__main__":
    unittest.main()
