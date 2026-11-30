import json

with open("evaluation_results.json", "r", encoding="utf-8") as file:
    data = json.load(file)

results = [
    item for item in data["results"]
    if "error" not in item
]

if not results:
    print("No successful evaluation results found.")
    raise SystemExit(1)

total_endpoints = len(results)

fixed_checks = sum(item["fixed_checks_applied"] for item in results)
adaptive_checks = sum(item["adaptive_checks_selected"] for item in results)

fixed_findings = sum(item["fixed_findings_count"] for item in results)
adaptive_findings = sum(item["adaptive_findings_count"] for item in results)

fixed_time = sum(item["fixed_time_seconds"] for item in results)
adaptive_time = sum(item["adaptive_time_seconds"] for item in results)

check_reduction = (
    (fixed_checks - adaptive_checks) / fixed_checks * 100
    if fixed_checks else 0
)

print("\n========== WEBGUARD EVALUATION METRICS ==========")
print("Successful endpoints:", total_endpoints)
print("Fixed checks:", fixed_checks)
print("Adaptive checks:", adaptive_checks)
print("Check reduction: {:.2f}%".format(check_reduction))

print("\nFixed findings:", fixed_findings)
print("Adaptive findings:", adaptive_findings)

print("\nFixed total time: {:.3f} seconds".format(fixed_time))
print("Adaptive total time: {:.3f} seconds".format(adaptive_time))

print("\nAverage fixed time: {:.3f} seconds".format(
    fixed_time / total_endpoints
))
print("Average adaptive time: {:.3f} seconds".format(
    adaptive_time / total_endpoints
))

print("\nNote:")
print("Finding counts are not accuracy measurements.")
print("Coverage and false-positive rate require verified ground truth.")
