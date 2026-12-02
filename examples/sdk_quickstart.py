"""Quickstart example demonstrating the AI SDL Compliance Python SDK."""

from __future__ import annotations

import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ai_sdl_compliance import ComplianceClient


def main() -> None:
    """Run an end-to-end SDK evaluation and print key governance outputs."""
    client = ComplianceClient()

    report = client.evaluate(
        project_name="Order Fulfillment API v1.2",
        requirements=(
            "REQ-001: Create order endpoint MUST validate stock atomically; "
            "acceptance criteria: 0 oversold units.\n"
            "REQ-002: NFR - P99 latency <= 150ms at 1,000 RPS with 99.95% availability."
        ),
        design_notes=(
            "Architecture: Modular order-service + normalized `orders` schema (3NF, FK).\n"
            "STRIDE Threat Model: mTLS + RBAC + input schema validation.\n"
            "Mapped REQ-IDs: REQ-001, REQ-002."
        ),
        code_diff=(
            "+# Implements REQ-001, REQ-002\n"
            "+def reserve_stock(order_id: str, sku: str) -> bool:\n"
            "+    return db.execute('UPDATE inventory SET qty = qty - 1 WHERE sku = %s AND qty > 0', (sku,))"
        ),
        test_logs=(
            "[pytest] 24 passed, 0 failed | coverage: 91.0%\n"
            "test_atomic_reserve_req_001 PASSED, test_p99_req_002 PASSED\n"
            "Semgrep SAST: 0 critical, 0 high, 0 medium | Gitleaks: 0 secrets | ZAP DAST: 0 findings."
        ),
        release_metadata=(
            "Release v1.2.0 | Linked REQ-IDs: REQ-001, REQ-002\n"
            "Rollout Strategy: Canary 10% -> 50% -> 100% with automatic rollback.\n"
            "DB Migration: Additive index verified backward-compatible.\n"
            "Runbook: docs/runbooks/order_service.md | Circuit breaker & timeout: 1500ms."
        ),
    )

    print("Verdict:", report.release_readiness.decision)
    print("Compliance Score:", report.executive_summary.overall_compliance_score)
    print("Traceability Coverage:", f"{report.evidence_bundle.traceability_coverage_pct}%")
    print("Blackboard Final Version:", f"v{report.blackboard_delta.final_version}")


if __name__ == "__main__":
    main()
