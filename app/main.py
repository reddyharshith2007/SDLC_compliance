"""Command-line SDK runner for AI SDL Compliance."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

# Ensure repository root is importable when invoked as `python app/main.py`.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from app.config.settings import ConfigurationError
from app.sdk import ComplianceClient
from app.services.compliance_service import (
    ArtifactValidationError,
    ComplianceServiceError,
    GovernanceReport,
)


def _parse_retention_overrides(raw_pairs: Sequence[str] | None) -> dict[str, int]:
    """Parse `council_id=depth` CLI arguments into a retention override mapping."""
    overrides: dict[str, int] = {}
    for item in raw_pairs or ():
        if "=" not in item:
            raise ArtifactValidationError(
                f"Invalid --retention value {item!r}; expected format <council_id>=<depth>."
            )
        council_id, raw_depth = item.split("=", 1)
        try:
            overrides[council_id.strip()] = int(raw_depth.strip())
        except ValueError as exc:
            raise ArtifactValidationError(
                f"Invalid retention depth in {item!r}; depth must be an integer."
            ) from exc
    return overrides


def _format_summary_text(report: GovernanceReport) -> str:
    """Format a concise human-readable SDK governance summary for terminal output."""
    summary = report.executive_summary
    rel = report.release_readiness
    bb = report.blackboard_delta
    ev = report.evidence_bundle

    lines = [
        f"=== AI SDL Compliance ({summary.project_name}) ===",
        f"Request ID          : {summary.request_id}",
        f"Advisory Verdict    : {rel.decision} (Readiness: {rel.readiness_score}%)",
        f"Compliance / Risk   : {summary.overall_compliance_score}% / {summary.overall_risk_score}% ({summary.risk_rating})",
        f"Active Agents       : {summary.active_agent_headcount}/{summary.total_roster_headcount}",
        f"LLM Escalation Rate : {summary.escalation_rate_pct}% ({summary.escalation_count} escalation(s))",
        f"3D Blackboard Delta : v{bb.initial_version} -> v{bb.final_version} ({bb.total_commits} commit(s))",
        f"REQ Traceability    : {ev.traceability_coverage_pct}% ({ev.fully_traced_req_ids}/{ev.total_req_ids})",
        f"Runtime Mode        : {summary.llm_mode_summary}",
        "",
        "Council Breakdown:",
    ]
    for council in report.council_evaluations:
        lines.append(
            f"  - {council.display_name} [{council.status}] "
            f"Compliance={council.compliance_score}% Risk={council.risk_score}% "
            f"BB=v{council.blackboard_version} Findings={len(council.findings)}"
        )

    if rel.blocking_issues:
        lines.append("")
        lines.append("Blocking Issues:")
        for issue in rel.blocking_issues:
            lines.append(f"  * {issue}")

    lines.append("")
    lines.append(f"Notice: {rel.human_approval_notice}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for the AI SDL Compliance SDK."""
    parser = argparse.ArgumentParser(
        prog="ai-sdl-compliance",
        description="Run Multi-Agent SDLC Compliance & Governance checks via the Python SDK.",
    )
    parser.add_argument(
        "--list-samples",
        action="store_true",
        help="List built-in sample SDLC artifact profiles and exit.",
    )
    parser.add_argument(
        "--list-councils",
        action="store_true",
        help="List all 7 SDLC governance councils and exit.",
    )
    parser.add_argument(
        "--sample",
        type=str,
        default=None,
        help="Evaluate a built-in sample profile by exact name.",
    )
    parser.add_argument("--project-name", type=str, default="Enterprise SDLC Service")
    parser.add_argument("--requirements", type=str, default=None, help="Path to requirements file.")
    parser.add_argument("--design", type=str, default=None, help="Path to design/architecture notes.")
    parser.add_argument("--diff", type=str, default=None, help="Path to code/PR diff file.")
    parser.add_argument("--tests", type=str, default=None, help="Path to test/scanner logs.")
    parser.add_argument("--release", type=str, default=None, help="Path to release metadata file.")
    parser.add_argument(
        "--council",
        action="append",
        dest="councils",
        help="Specific council ID or stage name to run (repeatable; defaults to all 7).",
    )
    parser.add_argument(
        "--deployment-model",
        choices=["model_a_onprem", "model_b_zero_retention"],
        default=None,
        help="Override deployment privacy model.",
    )
    parser.add_argument(
        "--waiver",
        action="append",
        dest="waivers",
        help="Requested waiver/exception note (repeatable).",
    )
    parser.add_argument(
        "--retention",
        action="append",
        dest="retentions",
        help="Override 3D Blackboard retention depth as <council_id>=<depth> (repeatable).",
    )
    parser.add_argument(
        "--env-file",
        type=str,
        default=None,
        help="Optional path to a .env configuration file.",
    )
    parser.add_argument(
        "--format",
        choices=["summary", "json", "markdown"],
        default="summary",
        help="Output format printed to stdout.",
    )
    parser.add_argument(
        "--export-dir",
        type=str,
        default=None,
        help="Optional directory to write Traceable Evidence Bundle (.md and .json).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 2 when the advisory release verdict is NO_GO.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the SDK CLI workflow and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        client = ComplianceClient(env_file=args.env_file, configure_logs=False)

        if args.list_samples:
            for name in client.list_samples():
                print(name)
            return 0

        if args.list_councils:
            print(json.dumps(client.get_roster_summary(), indent=2))
            return 0

        retention_overrides = _parse_retention_overrides(args.retentions)

        if args.sample:
            report = client.evaluate_sample(
                args.sample,
                councils=args.councils,
                deployment_model=args.deployment_model,
                retention_overrides=retention_overrides,
            )
        elif any(
            [args.requirements, args.design, args.diff, args.tests, args.release]
        ):
            report = client.evaluate_from_files(
                project_name=args.project_name,
                requirements_path=args.requirements,
                design_path=args.design,
                code_diff_path=args.diff,
                test_logs_path=args.tests,
                release_metadata_path=args.release,
                councils=args.councils,
                deployment_model=args.deployment_model,
                waivers_requested=args.waivers,
                retention_overrides=retention_overrides,
            )
        else:
            default_sample = client.list_samples()[0]
            report = client.evaluate_sample(
                default_sample,
                councils=args.councils,
                deployment_model=args.deployment_model,
                retention_overrides=retention_overrides,
            )

        if args.export_dir:
            client.export_report(report, args.export_dir)

        if args.format == "json":
            print(report.model_dump_json(indent=2))
        elif args.format == "markdown":
            print(report.evidence_bundle.report_markdown)
        else:
            print(_format_summary_text(report))

        if args.strict and report.release_readiness.decision == "NO_GO":
            return 2
        return 0

    except (ConfigurationError, ArtifactValidationError, ComplianceServiceError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected SDK failure: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
