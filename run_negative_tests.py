import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scanner import adaptive_check_endpoint


class TestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path == "/secure-html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.end_headers()
            self.wfile.write(b"<html><body>Secure test</body></html>")

        elif self.path == "/secure-api":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b'{"status":"secure"}')

        elif self.path == "/secure-asset":
            self.send_response(200)
            self.send_header("Content-Type", "text/css")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"body { margin: 0; }")

        else:
            self.send_error(404)

    def log_message(self, format, *args):
        pass


tests = [
    ("Secure HTML", "/secure-html", "html_page"),
    ("Secure JSON API", "/secure-api", "json_api"),
    ("Secure Resource", "/secure-asset", "other_resource"),
]

server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

base_url = f"http://127.0.0.1:{server.server_port}"
results = []

try:
    for name, path, expected_profile in tests:
        result = adaptive_check_endpoint(base_url + path)
        actual_count = len(result["findings"])

        passed = (
            result["profile"] == expected_profile
            and actual_count == 0
        )

        results.append({
            "endpoint": name,
            "expected_profile": expected_profile,
            "actual_profile": result["profile"],
            "expected_findings": 0,
            "actual_findings": actual_count,
            "passed": passed,
            "finding_titles": [
                item["title"] for item in result["findings"]
            ]
        })

finally:
    server.shutdown()
    server.server_close()

output = {
    "evaluation": "Controlled Negative Tests",
    "total_tests": len(results),
    "passed": sum(item["passed"] for item in results),
    "failed": sum(not item["passed"] for item in results),
    "results": results
}

with open("negative_test_results.json", "w", encoding="utf-8") as file:
    json.dump(output, file, indent=4)

print(json.dumps(output, indent=4))
print("\nResults saved to negative_test_results.json")
