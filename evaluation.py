import json
import time
import requests
from urllib.parse import urlparse

from scanner import SECURITY_HEADERS, adaptive_check_endpoint

TEST_ENDPOINTS = [
    {
        "type": "HTML",
        "url": "http://127.0.0.1:3000/",
    },
    {
        "type": "JSON API",
        "url": "http://127.0.0.1:3000/rest/products/search?q=apple",
    },
    {
        "type": "Redirect",
        "url": "http://127.0.0.1:3000/redirect?to=https://github.com/juice-shop/juice-shop",
    },
    {
        "type": "Other Resource",
        "url": "http://127.0.0.1:3000/styles.css",
    },
]

results = []

for endpoint in TEST_ENDPOINTS:
    url = endpoint["url"]

    print(f"\nTesting: {endpoint['type']}")

    try:
        fixed_start = time.perf_counter()

        response = requests.get(
            url,
            timeout=5,
            allow_redirects=False,
            headers={"User-Agent": "WebGuard-Security-Scanner/0.5"},
        )

        applicable_headers = [
            name for name in SECURITY_HEADERS
            if name != "Strict-Transport-Security"
            or urlparse(response.url).scheme.lower() == "https"
        ]

        fixed_findings = [
            name for name in applicable_headers
            if name not in response.headers
        ]

        fixed_elapsed = time.perf_counter() - fixed_start

        adaptive_start = time.perf_counter()
        adaptive = adaptive_check_endpoint(url)
        adaptive_elapsed = time.perf_counter() - adaptive_start

        results.append({
            "endpoint_type": endpoint["type"],
            "url": url,
            "status_code": response.status_code,
            "adaptive_profile": adaptive.get("profile"),
            "fixed_checks_applied": len(applicable_headers),
            "adaptive_checks_selected": len(adaptive.get("selected_checks", [])),
            "fixed_findings_count": len(fixed_findings),
            "fixed_findings": fixed_findings,
            "adaptive_findings_count": len(adaptive.get("findings", [])),
            "adaptive_findings": [
                finding.get("title")
                for finding in adaptive.get("findings", [])
            ],
            "fixed_time_seconds": round(fixed_elapsed, 3),
            "adaptive_time_seconds": round(adaptive_elapsed, 3),
        })

    except Exception as error:
        results.append({
            "endpoint_type": endpoint["type"],
            "url": url,
            "error": str(error),
        })

output = {
    "evaluation": "Fixed vs Adaptive Scanning Comparison",
    "methodology": "Passive HTTP security-header checks",
    "note": "Fixed and adaptive checks use separate requests with matching timeout and redirect settings.",
    "results": results,
}

with open("evaluation_results.json", "w", encoding="utf-8") as file:
    json.dump(output, file, indent=4)

print("\n========== FIXED VS ADAPTIVE RESULTS ==========")
print(json.dumps(output, indent=4))
print("\nResults saved to evaluation_results.json")
