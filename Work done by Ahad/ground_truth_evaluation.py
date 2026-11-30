import json
from scanner import SECURITY_HEADERS

GROUND_TRUTH_CASES = [
    {
        "id": "GT-01",
        "endpoint_type": "HTML",
        "expected_profile": "html_page",
        "expected_checks": [
            "content_security_policy",
            "x_content_type_options",
            "x_frame_options",
            "referrer_policy",
            "https_hsts_applicability",
        ],
        "expected_findings": [
            "Missing Content-Security-Policy header",
            "Missing X-Content-Type-Options header",
            "Missing X-Frame-Options header",
            "Missing Referrer-Policy header",
        ],
        "protocol": "HTTP",
    },
    {
        "id": "GT-02",
        "endpoint_type": "JSON API",
        "expected_profile": "json_api",
        "expected_checks": [
            "x_content_type_options",
            "cache_control_for_api_response",
        ],
        "expected_findings": [
            "Missing X-Content-Type-Options header",
            "Cache-Control not specified on API response",
        ],
        "protocol": "HTTP",
    },
    {
        "id": "GT-03",
        "endpoint_type": "Redirect",
        "expected_profile": "redirect",
        "expected_checks": [
            "record_redirect_status",
            "record_location_header",
        ],
        "expected_findings": [],
        "protocol": "HTTP",
    },
    {
        "id": "GT-04",
        "endpoint_type": "Other Resource",
        "expected_profile": "other_resource",
        "expected_checks": [
            "x_content_type_options",
            "cache_control_metadata",
        ],
        "expected_findings": [
            "Missing X-Content-Type-Options header",
        ],
        "protocol": "HTTP",
    },
]

output = {
    "evaluation": "WebGuard Ground Truth Test Definitions",
    "methodology": "Expected behavior defined from the implemented scanner rules.",
    "security_headers": SECURITY_HEADERS,
    "cases": GROUND_TRUTH_CASES,
}

with open("ground_truth_cases.json", "w", encoding="utf-8") as file:
    json.dump(output, file, indent=4)

print("Ground-truth test definitions created.")
print("Total test cases:", len(GROUND_TRUTH_CASES))
for case in GROUND_TRUTH_CASES:
    print(case["id"], "-", case["endpoint_type"])
