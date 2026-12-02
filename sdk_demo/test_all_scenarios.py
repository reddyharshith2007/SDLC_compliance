
from ai_sdl_compliance import ComplianceClient

client = ComplianceClient()

for sample in client.list_samples():
    print("\n" + "=" * 60)
    print("PROJECT:", sample)
    print("=" * 60)

    report = client.evaluate_sample(sample)

    print("Decision:", report.release_readiness.decision)
    print("Risk score:", report.executive_summary.overall_risk_score)
    print("Councils executed:", len(report.council_evaluations))
