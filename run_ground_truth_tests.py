import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scanner import adaptive_check_endpoint

with open("ground_truth_cases.json", "r", encoding="utf-8") as file:
    ground_truth = json.load(file)

class TestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path == "/html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Test</body></html>")

        elif self.path == "/api":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"test"}')

        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/html")
            self.end_headers()

        elif self.path == "/asset":
            self.send_response(200)
            self.send_header("Content-Type", "text/css")
            self.end_headers()
            self.wfile.write(b"body { margin: 0; }")

        else:
            self.send_error(404)

    def log_message(self, format, *args):
        pass


paths = {
    "GT-01": "/html",
    "GT-02": "/api",
    "GT-03": "/redirect",
    "GT-04": "/asset"
}

server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

base_url = f"http://127.0.0.1:{server.server_port}"

results = []
total_tp = 0
total_fp = 0
total_fn = 0
profile_correct = 0

try:
    for case in ground_truth["cases"]:
        result = adaptive_check_endpoint(
            base_url + paths[case["id"]]
        )

        expected = set(case["expected_findings"])
        actual = {
            item["title"] for item in result["findings"]
        }

        tp = len(expected & actual)
        fp = len(actual - expected)
        fn = len(expected - actual)

        profile_passed = (
            result["profile"] == case["expected_profile"]
        )

        titles_passed = expected == actual

        total_tp += tp
        total_fp += fp
        total_fn += fn

        if profile_passed:
            profile_correct += 1

        results.append({
            "test_id": case["id"],
            "endpoint": case["endpoint_type"],
            "expected_profile": case["expected_profile"],
            "actual_profile": result["profile"],
            "profile_passed": profile_passed,
            "expected_findings": sorted(expected),
            "actual_findings": sorted(actual),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "finding_titles_passed": titles_passed,
            "passed": profile_passed and titles_passed
        })

finally:
    server.shutdown()
    server.server_close()

precision = (
    total_tp / (total_tp + total_fp)
    if total_tp + total_fp else 0
)

recall = (
    total_tp / (total_tp + total_fn)
    if total_tp + total_fn else 0
)

f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

output = {
    "evaluation": "Controlled Ground Truth Tests",
    "methodology": ground_truth["methodology"],
    "total_tests": len(results),
    "passed": sum(item["passed"] for item in results),
    "failed": sum(not item["passed"] for item in results),
    "profile_accuracy": profile_correct / len(results),
    "true_positives": total_tp,
    "false_positives": total_fp,
    "false_negatives": total_fn,
    "precision": precision,
    "recall": recall,
    "f1_score": f1,
    "results": results,
    "limitation": (
        "Expected findings are based on implemented scanner rules. "
        "These controlled tests verify expected behavior, not "
        "independent real-world vulnerability accuracy."
    )
}

with open("ground_truth_test_results.json", "w", encoding="utf-8") as file:
    json.dump(output, file, indent=4)

print(json.dumps(output, indent=4))
print("\nResults saved to ground_truth_test_results.json")
