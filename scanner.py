import requests
from urllib.parse import urlparse


SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "description": (
            "The response does not include a Content-Security-Policy "
            "header. CSP can help restrict the sources from which a "
            "browser loads content. Its absence alone does not prove "
            "an exploitable vulnerability."
        ),
        "remediation": (
            "Review the application's content requirements and configure "
            "an appropriate Content-Security-Policy. Consider report-only "
            "mode before enforcing a new policy."
        ),
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "description": (
            "The response does not include X-Content-Type-Options. "
            "Without this header, browsers may perform MIME-type sniffing "
            "in situations where that behavior could create risk."
        ),
        "remediation": (
            "Where appropriate, configure X-Content-Type-Options: nosniff "
            "and ensure the server returns correct Content-Type values."
        ),
    },
    "X-Frame-Options": {
        "severity": "Low",
        "description": (
            "The response does not include X-Frame-Options. Depending "
            "on other protections and application behavior, this may "
            "increase exposure to clickjacking."
        ),
        "remediation": (
            "Configure an appropriate X-Frame-Options policy or use "
            "the Content-Security-Policy frame-ancestors directive."
        ),
    },
    "Strict-Transport-Security": {
        "severity": "Low",
        "description": (
            "The HTTPS response does not include Strict-Transport-Security. "
            "HSTS can instruct browsers to use HTTPS for future requests. "
            "This check is applicable to HTTPS responses."
        ),
        "remediation": (
            "For HTTPS deployments, consider configuring an appropriate "
            "Strict-Transport-Security policy after confirming that the "
            "domain and its subdomains support HTTPS as intended."
        ),
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": (
            "The response does not explicitly include Referrer-Policy. "
            "The browser's default behavior may still provide protection, "
            "so the missing header alone does not prove information "
            "disclosure."
        ),
        "remediation": (
            "Consider configuring Referrer-Policy: "
            "strict-origin-when-cross-origin, or another policy suited "
            "to the application's privacy and navigation requirements."
        ),
    },
}


# Transparent prototype scoring: these are prioritization points, not
# probabilities or proof that a finding is exploitable.
SEVERITY_SCORES = {
    "High": 90,
    "Medium": 60,
    "Low": 30,
    "Informational": 10,
}


def assess_finding(
    finding: dict,
    endpoint_url: str = "",
    status_code=None,
    response_headers=None,
) -> dict:
    """Attach a transparent risk score, confidence label, and observed evidence."""
    assessed = dict(finding)
    severity = assessed.get("severity", "Informational")
    assessed["risk_score"] = SEVERITY_SCORES.get(severity, 10)

    description = assessed.get("description", "") or ""
    evidence_endpoint = (
        assessed.get("url")
        or assessed.get("endpoint_url")
        or endpoint_url
    )
    if not evidence_endpoint and description.startswith("Endpoint: "):
        evidence_endpoint = description.splitlines()[0][len("Endpoint: "):].strip()

    title = assessed.get("title", "Unnamed finding")
    missing_header = None
    if title.startswith("Missing ") and title.endswith(" header"):
        missing_header = title[len("Missing "):-len(" header")]
    elif title.startswith("Cache-Control not specified"):
        missing_header = "Cache-Control"

    if assessed.get("evidence"):
        evidence = assessed["evidence"]
    elif missing_header and response_headers is not None:
        observed_value = response_headers.get(missing_header)
        if not observed_value:
            status_text = f"HTTP {status_code}" if status_code is not None else "HTTP response"
            location_text = f" from {evidence_endpoint}" if evidence_endpoint else ""
            evidence = (
                f"{status_text}{location_text} did not include the "
                f"{missing_header} response header."
            )
        else:
            evidence = (
                f"The {missing_header} response header was present "
                f"({observed_value!s}); review the finding context."
            )
    else:
        evidence = (
            f"WebGuard recorded: {title}. "
            f"Endpoint: {evidence_endpoint or 'not recorded'}."
        )

    assessed["evidence"] = evidence

    # High confidence means the scanner directly observed the response
    # header state. It does not mean exploitability is confirmed.
    if assessed.get("confidence"):
        confidence = assessed["confidence"]
    elif missing_header and response_headers is not None:
        confidence = "High"
    elif evidence_endpoint:
        confidence = "Medium"
    else:
        confidence = "Low"

    assessed["confidence"] = confidence
    return assessed


def check_target(target_url: str) -> dict:
    """Check security response headers on an authorized HTTP/HTTPS target.

    Missing security headers are reported as hardening findings, not as
    proof that the target is exploitable.
    """
    try:
        response = requests.get(
            target_url,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": "WebGuard-Security-Scanner/0.4"},
        )

        final_url = response.url
        final_scheme = urlparse(final_url).scheme.lower()

        headers_found = {
            header: response.headers.get(header)
            for header in SECURITY_HEADERS
        }

        findings = []

        for header, details in SECURITY_HEADERS.items():
            if header == "Strict-Transport-Security" and final_scheme != "https":
                continue

            header_value = response.headers.get(header)
            if not header_value:
                findings.append({
                    "title": f"Missing {header} header",
                    "severity": details["severity"],
                    "description": details["description"],
                    "remediation": details["remediation"],
                    "url": final_url,
                })

        findings = [
            assess_finding(
                finding,
                endpoint_url=final_url,
                status_code=response.status_code,
                response_headers=response.headers,
            )
            for finding in findings
        ]

        return {
            "target_url": target_url,
            "final_url": final_url,
            "http_status": response.status_code,
            "reachable": True,
            "security_headers": headers_found,
            "findings": findings,
        }

    except requests.RequestException as error:
        return {
            "target_url": target_url,
            "reachable": False,
            "error": str(error),
            "findings": [],
        }


def save_findings(scan_id: int, findings: list) -> None:
    """Replace findings for one scan, including their risk assessment fields."""
    from database import get_connection

    connection = get_connection()
    try:
        connection.execute(
            "DELETE FROM vulnerabilities WHERE scan_id = ?",
            (scan_id,),
        )

        for finding in findings:
            assessed = assess_finding(finding)
            connection.execute(
                """
                INSERT INTO vulnerabilities
                (scan_id, title, severity, description, remediation,
                 risk_score, confidence, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    assessed.get("title", "Unnamed finding"),
                    assessed.get("severity", "Informational"),
                    assessed.get("description", ""),
                    assessed.get("remediation", ""),
                    assessed.get("risk_score", 10),
                    assessed.get("confidence", "Low"),
                    assessed.get("evidence", ""),
                ),
            )

        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


# -----------------------------
# Rule-based adaptive endpoint checks
# -----------------------------
def adaptive_check_endpoint(endpoint_url: str, discovered_content_type: str = "") -> dict:
    """Select and run safe passive checks based on endpoint response type.

    This is a deterministic rule-based prototype, not an AI model or exploit scanner.
    The caller should pass only endpoints discovered on the authorized target origin.
    """
    try:
        response = requests.get(
            endpoint_url,
            timeout=5,
            allow_redirects=False,
            headers={"User-Agent": "WebGuard-Security-Scanner/0.5"},
        )
    except requests.RequestException as error:
        return {
            "endpoint_url": endpoint_url,
            "content_type": discovered_content_type or None,
            "status_code": None,
            "profile": "unreachable",
            "selected_checks": [],
            "rationale": "The endpoint could not be reached, so no response checks were run.",
            "findings": [],
            "error": str(error)[:200],
        }

    content_type = response.headers.get("Content-Type", discovered_content_type or "")
    content_type_lower = content_type.lower()
    status_code = response.status_code
    headers = response.headers
    findings = []

    if 300 <= status_code < 400:
        profile = "redirect"
        selected_checks = ["record_redirect_status", "record_location_header"]
        rationale = "Redirect responses are recorded as metadata; no redirect is followed or treated as a vulnerability by itself."
    elif "text/html" in content_type_lower or "application/xhtml" in content_type_lower:
        profile = "html_page"
        selected_checks = [
            "content_security_policy", "x_content_type_options",
            "x_frame_options", "referrer_policy", "https_hsts_applicability",
        ]
        rationale = "HTML can be rendered by a browser, so browser-facing security-header checks are relevant."
        scheme = urlparse(response.url).scheme.lower()
        for header, details in SECURITY_HEADERS.items():
            if header == "Strict-Transport-Security" and scheme != "https":
                continue
            if not headers.get(header):
                findings.append({
                    "title": f"Missing {header} header",
                    "severity": details["severity"],
                    "description": f"Endpoint: {endpoint_url}\n{details['description']}",
                    "remediation": details["remediation"],
                })
    elif "json" in content_type_lower:
        profile = "json_api"
        selected_checks = ["x_content_type_options", "cache_control_for_api_response"]
        rationale = "JSON responses are treated as API-like endpoints; browser MIME-sniffing protection and cache policy are checked."
        if not headers.get("X-Content-Type-Options"):
            findings.append({
                "title": "Missing X-Content-Type-Options header",
                "severity": "Low",
                "description": f"JSON/API endpoint: {endpoint_url}\nThe response omits X-Content-Type-Options; this may allow MIME-type sniffing in some browser contexts.",
                "remediation": "Where appropriate, configure X-Content-Type-Options: nosniff and return the correct Content-Type.",
            })
        if not headers.get("Cache-Control"):
            findings.append({
                "title": "Cache-Control not specified on API response",
                "severity": "Informational",
                "description": f"JSON/API endpoint: {endpoint_url}\nThe response does not specify Cache-Control. Whether caching is appropriate depends on the sensitivity of the response data.",
                "remediation": "Review the response data and configure an explicit Cache-Control policy, especially for sensitive or authenticated responses.",
            })
    else:
        profile = "other_resource"
        selected_checks = ["x_content_type_options", "cache_control_metadata"]
        rationale = "The content type is not HTML or JSON, so only general response-header metadata checks are selected."
        if not headers.get("X-Content-Type-Options"):
            findings.append({
                "title": "Missing X-Content-Type-Options header",
                "severity": "Low",
                "description": f"Endpoint: {endpoint_url}\nThe response omits X-Content-Type-Options.",
                "remediation": "Where appropriate, configure X-Content-Type-Options: nosniff and return the correct Content-Type.",
            })

    findings = [
        assess_finding(
            finding,
            endpoint_url=endpoint_url,
            status_code=status_code,
            response_headers=headers,
        )
        for finding in findings
    ]

    return {
        "endpoint_url": endpoint_url,
        "content_type": content_type or None,
        "status_code": status_code,
        "profile": profile,
        "selected_checks": selected_checks,
        "rationale": rationale,
        "findings": findings,
    }
