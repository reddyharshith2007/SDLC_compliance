# AI SDL Compliance Python SDK

Multi-Agent Council-Based SDLC Compliance & Governance SDK implementing Two-Layer Orchestration, a 49-agent roster across 7 SDLC councils, a validated 3D Central Blackboard, Two-Tier Session Recording, Go/No-Go Release Readiness Assessment, and Traceable Evidence Bundles (`Requirements -> Code -> Tests -> Release`).

## Installation

```bash
pip install -e .
```

Or install runtime dependencies directly:

```bash
pip install -r requirements.txt
```

## Python SDK Usage

```python
from ai_sdl_compliance import ComplianceClient

client = ComplianceClient()

# 1. Evaluate custom SDLC artifacts
report = client.evaluate(
    project_name="Payment Gateway v2.4",
    requirements="REQ-001: Validate idempotency keys; P99 <= 250ms.",
    design_notes="Normalized schema, STRIDE reviewed, covers REQ-001.",
    code_diff="# Implements REQ-001\nquery = 'SELECT 1 WHERE key = %s'",
    test_logs="pytest: 42 passed, 0 failed | coverage: 88.0% | test_req_001 PASSED",
    release_metadata="Canary 10% -> 100%, rollback ready, runbook: docs/runbook.md, timeout 2s, REQ-001",
)

print(report.release_readiness.decision)
print(report.executive_summary.overall_risk_score)
print(report.evidence_bundle.traceability_coverage_pct)

# 2. Evaluate a single SDLC stage or council
code_report = client.evaluate_stage(
    "code_review",
    code_diff="STRIPE_API_KEY = 'sk-live-secret'",
)

# 3. Evaluate artifacts directly from files and export evidence bundle
# file_report = client.evaluate_from_files(
#     requirements_path="docs/requirements.md",
#     code_diff_path="pr.diff",
#     test_logs_path="ci.log",
# )
# client.export_report(file_report, output_dir="./compliance_reports")
```

## CLI Usage

```bash
python -m app.main --list-samples
python -m app.main --list-councils
python -m app.main --sample "Auth Token Service v1.8 (Clean / Go)" --format summary
python -m app.main --sample "Billing Hotfix v3.0.1 (Critical Blockers / No-Go)" --strict
```
