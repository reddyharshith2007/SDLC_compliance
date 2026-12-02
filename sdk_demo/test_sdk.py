
from pathlib import Path

from ai_sdl_compliance import ComplianceClient

print("=" * 60)
print("       AI SDLC COMPLIANCE SDK - LIVE DEMO")
print("=" * 60)

# 1. Initialize SDK
print("\n[1] Initializing SDK...")
client = ComplianceClient()
print("SDK initialized successfully!")

# 2. Display agent roster
print("\n[2] Checking agent roster...")
roster = client.get_roster_summary()

print("Total agents:", roster["total_agents"])
print("Number of councils:", len(roster["councils"]))

# 3. Display available sample projects
print("\n[3] Available sample projects:")
samples = client.list_samples()

for sample in samples:
    print("-", sample)

# 4. Run a sample SDLC compliance evaluation
print("\n[4] Running compliance evaluation...")

if not samples:
    raise RuntimeError("No built-in sample profiles available.")

report = client.evaluate_sample(samples[0])

print("\nEvaluation completed!")

# 5. Display governance decision
print("\n[5] GOVERNANCE RESULTS")

print("Project:", report.executive_summary.project_name)
print("Release decision:", report.release_readiness.decision)

# 6. Display evidence bundle information
print("\n[6] Exporting compliance evidence...")

output_directory = Path("sdk_demo/reports")

exported_files = client.export_report(
    report,
    output_directory
)

print("Markdown report:", exported_files["markdown"])
print("JSON report:", exported_files["json"])

print("\n" + "=" * 60)
print("          SDK DEMO COMPLETED")
print("=" * 60)
