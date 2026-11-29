from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, HttpUrl
from io import BytesIO
from html import escape
import json
from urllib.parse import urlparse
import requests
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)

from database import get_connection
from scanner import check_target, save_findings, adaptive_check_endpoint
from recon import discover_endpoints, discover_endpoints_browser


app = FastAPI(
    title="WebGuard",
    description="AI-Assisted Adaptive Web Security Platform",
    version="0.2.0"
)


# -----------------------------
# Initialize database
# -----------------------------
def initialize_database():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                remediation TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS endpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                status_code INTEGER,
                content_type TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS adaptive_test_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                endpoint_url TEXT NOT NULL,
                content_type TEXT,
                status_code INTEGER,
                profile TEXT NOT NULL,
                selected_checks TEXT NOT NULL,
                rationale TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS retest_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_scan_id INTEGER NOT NULL,
                retest_scan_id INTEGER NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                before_findings TEXT NOT NULL,
                after_findings TEXT NOT NULL,
                FOREIGN KEY (original_scan_id) REFERENCES scans(id),
                FOREIGN KEY (retest_scan_id) REFERENCES scans(id)
            )
        """)

        connection.commit()
    finally:
        connection.close()


initialize_database()


class ScanRequest(BaseModel):
    target_url: HttpUrl


# -----------------------------
# Dashboard
# -----------------------------
@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>WebGuard | Security Dashboard</title>
        <style>
            :root {
                color-scheme: dark;
                --bg: #0b1120;
                --panel: #141e30;
                --border: #29364b;
                --text: #edf3ff;
                --muted: #9aaac2;
                --accent: #58b5ff;
                --green: #48d6a0;
                --red: #ff7777;
                --yellow: #ffd166;
            }
            * { box-sizing: border-box; }
            body {
                margin: 0;
                background: var(--bg);
                color: var(--text);
                font-family: "Segoe UI", Arial, sans-serif;
            }
            header {
                padding: 25px 6%;
                border-bottom: 1px solid var(--border);
                background: #10192a;
                display: flex;
                justify-content: space-between;
                align-items: center;
                flex-wrap: wrap;
                gap: 16px;
            }
            .brand { font-size: 25px; font-weight: 800; }
            .brand span { color: var(--accent); }
            .subtitle, .muted { color: var(--muted); }
            .subtitle { font-size: 13px; margin-top: 5px; }
            .container { max-width: 1200px; margin: 30px auto; padding: 0 20px; }
            h1 { font-size: 27px; }
            .panel, .stat {
                background: var(--panel);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 20px;
                margin-top: 22px;
            }
            .stats {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                gap: 15px;
                margin-top: 24px;
            }
            .stat-label { color: var(--muted); font-size: 13px; }
            .stat-value { font-size: 30px; font-weight: 750; margin-top: 10px; }
            .form-row { display: flex; gap: 12px; margin-top: 15px; }
            input {
                flex: 1;
                min-width: 0;
                padding: 12px;
                color: var(--text);
                background: var(--bg);
                border: 1px solid var(--border);
                border-radius: 8px;
            }
            button, .link-button {
                border: 0;
                border-radius: 7px;
                padding: 10px 12px;
                background: var(--accent);
                color: #071321;
                font-weight: 700;
                cursor: pointer;
                text-decoration: none;
                display: inline-block;
                font-size: 12px;
            }
            button:disabled { opacity: .5; cursor: wait; }
            .secondary { background: #26364d; color: var(--text); }
            .danger { background: #612b39; color: #ffe7ec; }
            .table-wrap { overflow-x: auto; }
            table { width: 100%; border-collapse: collapse; margin-top: 15px; }
            th, td {
                padding: 13px 10px;
                border-bottom: 1px solid var(--border);
                text-align: left;
                vertical-align: top;
            }
            th {
                color: var(--muted);
                font-size: 12px;
                text-transform: uppercase;
            }
            td.target { overflow-wrap: anywhere; min-width: 180px; }
            .status {
                display: inline-block;
                border-radius: 20px;
                padding: 5px 9px;
                font-size: 12px;
                background: #26364d;
            }
            .completed { color: var(--green); }
            .pending { color: var(--yellow); }
            .failed { color: var(--red); }
            .message { margin-top: 14px; color: var(--muted); white-space: pre-wrap; }
            .notice {
                border-left: 3px solid var(--yellow);
                padding: 12px;
                background: #201f23;
                color: #e5d9b5;
                font-size: 13px;
                margin-top: 18px;
            }
            .actions { display: flex; flex-wrap: wrap; gap: 6px; min-width: 230px; }
            footer { text-align: center; color: var(--muted); padding: 30px; }
            @media (max-width: 700px) {
                .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
                .form-row { flex-direction: column; }
                .container { padding: 0 14px; }
            }
        </style>
    </head>
    <body>
        <header>
            <div>
                <div class="brand">WEB<span>GUARD</span></div>
                <div class="subtitle">AI-Assisted Adaptive Web Security Platform</div>
            </div>
            <a class="link-button secondary" href="/docs">API Documentation</a>
        </header>

        <main class="container">
            <h1>Security Dashboard</h1>
            <div class="muted">Monitor scans, review findings and discover endpoints.</div>

            <section class="stats">
                <div class="stat"><div class="stat-label">Total Scans</div><div class="stat-value" id="totalScans">—</div></div>
                <div class="stat"><div class="stat-label">Completed Scans</div><div class="stat-value" id="completedScans">—</div></div>
                <div class="stat"><div class="stat-label">Total Findings</div><div class="stat-value" id="totalFindings">—</div></div>
                <div class="stat"><div class="stat-label">High Severity</div><div class="stat-value" id="highFindings">—</div></div>
                <div class="stat"><div class="stat-label">Average Risk Score</div><div class="stat-value" id="averageRiskScore">?</div></div>
            </section>

            <section class="panel">
                <h2>Start a Scan</h2>
                <div class="muted">Enter a target you own or have permission to test.</div>
                <form id="scanForm">
                    <div class="form-row">
                        <input id="targetUrl" type="url"
                            placeholder="http://127.0.0.1:3000/"
                            value="http://127.0.0.1:3000/" required>
                        <button id="createButton" type="submit">Create Scan</button>
                    </div>
                </form>
                <div id="message" class="message" role="status"></div>
                <div class="notice">
                    Use only authorized targets and isolated test environments.
                    This prototype checks HTTP security headers and discovers
                    linked HTML pages; it is not a complete penetration test.
                </div>
            </section>

            <section class="panel">
                <h2>Scan History</h2>
                <div class="table-wrap">
                    <table>
                        <thead><tr>
                            <th>ID</th><th>Target</th><th>Status</th>
                            <th>Findings</th><th>Actions</th>
                        </tr></thead>
                        <tbody id="scanRows">
                            <tr><td colspan="5">Loading scans...</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>
        </main>

        <footer>WebGuard · Security monitoring prototype</footer>

        <script>
            const rowsElement = document.getElementById("scanRows");
            const messageElement = document.getElementById("message");

            function showMessage(message) {
                messageElement.textContent = message;
            }

            async function apiRequest(url, options = {}) {
                const response = await fetch(url, options);
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.detail || "Request failed");
                return data;
            }

            async function loadDashboard() {
                rowsElement.textContent = "";

                try {
                    const scans = await apiRequest("/scans");
                    document.getElementById("totalScans").textContent = scans.length;
                    document.getElementById("completedScans").textContent =
                        scans.filter(s => s.status === "completed").length;

                    const summaries = await Promise.all(scans.map(async scan => {
                        try {
                            return await apiRequest(`/scans/${scan.id}/summary`);
                        } catch {
                            return {scan_id: scan.id, total_findings: 0,
                                severity_counts: {High: 0}};
                        }
                    }));

                    const summaryMap = new Map(
                        summaries.map(s => [s.scan_id, s])
                    );
                    document.getElementById("totalFindings").textContent =
                        summaries.reduce((sum, s) => sum + (s.total_findings || 0), 0);
                    document.getElementById("highFindings").textContent =
                        summaries.reduce((sum, s) =>
                            sum + (s.severity_counts?.High || 0), 0);

                    const totalRiskScore = summaries.reduce(
                        (sum, s) => sum + (s.total_risk_score || 0), 0
                    );
                    const totalRiskFindings = summaries.reduce(
                        (sum, s) => sum + (s.total_findings || 0), 0
                    );

                    document.getElementById("averageRiskScore").textContent =
                        totalRiskFindings
                            ? (totalRiskScore / totalRiskFindings).toFixed(1)
                            : "0";

                    if (!scans.length) {
                        const row = document.createElement("tr");
                        const cell = document.createElement("td");
                        cell.colSpan = 5;
                        cell.textContent = "No scans yet. Create your first scan above.";
                        row.appendChild(cell);
                        rowsElement.appendChild(row);
                        return;
                    }

                    for (const scan of scans) {
                        const summary = summaryMap.get(scan.id);
                        const row = document.createElement("tr");

                        const idCell = document.createElement("td");
                        idCell.textContent = scan.id;

                        const targetCell = document.createElement("td");
                        targetCell.className = "target";
                        targetCell.textContent = scan.target_url;

                        const statusCell = document.createElement("td");
                        const status = document.createElement("span");
                        status.className = "status " + (scan.status || "pending");
                        status.textContent = scan.status || "pending";
                        statusCell.appendChild(status);

                        const findingsCell = document.createElement("td");
                        findingsCell.textContent = summary?.total_findings ?? "—";

                        const actions = document.createElement("td");
                        actions.className = "actions";

                        const runButton = document.createElement("button");
                        runButton.textContent = "Run";
                        runButton.disabled = scan.status === "running";
                        runButton.onclick = () => runScan(scan.id, runButton);

                        function makeLink(label, url, newTab = false) {
                            const link = document.createElement("a");
                            link.className = "link-button secondary";
                            link.href = url;
                            link.textContent = label;
                            if (newTab) {
                                link.target = "_blank";
                                link.rel = "noopener noreferrer";
                            }
                            return link;
                        }

                        const deleteButton = document.createElement("button");
                        deleteButton.className = "danger";
                        deleteButton.textContent = "Delete";
                        deleteButton.onclick = () => deleteScan(scan.id, deleteButton);

                        actions.append(
                            runButton,
                            makeLink("Findings", `/scans/${scan.id}/findings/view`, true),
                            makeLink("Summary", `/scans/${scan.id}/summary`, true),
                            makeLink("Endpoints", `/scans/${scan.id}/endpoints`, true),
                            makeLink("Adaptive Tests", `/scans/${scan.id}/adaptive-tests`, true),
                            makeLink("PDF Report", `/scans/${scan.id}/report/pdf`),
                            makeLink("HTML Report", `/scans/${scan.id}/report/html`, true),
                            deleteButton
                        );

                        row.append(idCell, targetCell, statusCell, findingsCell, actions);
                        rowsElement.appendChild(row);
                    }
                } catch (error) {
                    rowsElement.textContent = "";
                    const row = document.createElement("tr");
                    const cell = document.createElement("td");
                    cell.colSpan = 5;
                    cell.textContent = "Could not load scans: " + error.message;
                    row.appendChild(cell);
                    rowsElement.appendChild(row);
                }
            }

            async function runScan(scanId, button) {
                button.disabled = true;
                showMessage(`Running security scan and reconnaissance for scan ${scanId}...`);
                try {
                    await apiRequest(`/scans/${scanId}/run`, {method: "POST"});
                    showMessage(`Scan ${scanId} completed.`);
                    await loadDashboard();
                } catch (error) {
                    showMessage(`Scan ${scanId} failed: ${error.message}`);
                    button.disabled = false;
                }
            }

            async function deleteScan(scanId, button) {
                if (!confirm(`Delete scan ${scanId}, its findings and endpoints?`)) return;
                button.disabled = true;
                try {
                    await apiRequest(`/scans/${scanId}`, {method: "DELETE"});
                    showMessage(`Scan ${scanId} deleted.`);
                    await loadDashboard();
                } catch (error) {
                    showMessage(`Delete failed: ${error.message}`);
                    button.disabled = false;
                }
            }

            document.getElementById("scanForm").addEventListener("submit", async event => {
                event.preventDefault();
                const targetUrl = document.getElementById("targetUrl").value.trim();
                const button = document.getElementById("createButton");
                button.disabled = true;
                showMessage("Creating scan...");
                try {
                    const result = await apiRequest("/scans", {
                        method: "POST",
                        headers: {"Content-Type": "application/json"},
                        body: JSON.stringify({target_url: targetUrl})
                    });
                    showMessage(`Scan ${result.scan_id} created. Click Run to execute it.`);
                    await loadDashboard();
                } catch (error) {
                    showMessage("Could not create scan: " + error.message);
                } finally {
                    button.disabled = false;
                }
            });

            loadDashboard();
        </script>
    </body>
    </html>
    """


# -----------------------------
# Basic API endpoints
# -----------------------------
@app.get("/api")
def home():
    return {
        "project": "WebGuard",
        "status": "running",
        "message": "Welcome to WebGuard!"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


# -----------------------------
# Create and list scans
# -----------------------------
@app.post("/scans")
def create_scan(request: ScanRequest):
    connection = get_connection()
    try:
        cursor = connection.execute(
            "INSERT INTO scans (target_url, status) VALUES (?, ?)",
            (str(request.target_url), "pending")
        )
        scan_id = cursor.lastrowid
        connection.commit()
        return {
            "scan_id": scan_id,
            "target_url": str(request.target_url),
            "status": "pending"
        }
    finally:
        connection.close()


@app.get("/scans")
def get_scans():
    connection = get_connection()
    try:
        rows = connection.execute("""
            SELECT id, target_url, status, created_at
            FROM scans ORDER BY id DESC
        """).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


@app.get("/scan-test")
def scan_test():
    return check_target("http://127.0.0.1:3000/")


# -----------------------------
# Run security scan + recon
# -----------------------------
@app.post("/scans/{scan_id}/run")
def run_scan(scan_id: int):
    connection = get_connection()

    try:
        scan = connection.execute(
            "SELECT id, target_url FROM scans WHERE id = ?",
            (scan_id,)
        ).fetchone()
    finally:
        connection.close()

    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    target_url = scan["target_url"]

    # Keep the existing baseline scan so current behavior remains available.
    result = check_target(target_url)

    if not result["reachable"]:
        raise HTTPException(
            status_code=502,
            detail=result.get("error", "Target could not be reached")
        )

    # Discover endpoints using a browser for JavaScript-heavy applications.
    try:
        discovered = discover_endpoints_browser(target_url)
        recon_error = None
    except Exception as browser_error:
        try:
            discovered = discover_endpoints(target_url)
            recon_error = (
                "Browser discovery failed; lightweight discovery was used. "
                f"Browser error: {str(browser_error)[:200]}"
            )
        except Exception as fallback_error:
            discovered = []
            recon_error = (
                "Browser discovery failed: "
                f"{str(browser_error)[:200]}. "
                "Lightweight discovery also failed: "
                f"{str(fallback_error)[:200]}"
            )

    # Only run adaptive checks on the same origin as the requested target.
    def origin_of(value):
        parsed = urlparse(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            return None
        return parsed.scheme.lower(), parsed.hostname.lower(), port

    target_origin = origin_of(target_url)
    endpoint_rows = []
    adaptive_runs = []
    adaptive_findings = []
    seen_urls = set()

    for endpoint in discovered[:30]:
        if isinstance(endpoint, str):
            endpoint_url = endpoint
            status_code = None
            content_type = None
        elif isinstance(endpoint, dict):
            endpoint_url = endpoint.get("url") or endpoint.get("endpoint") or endpoint.get("href")
            status_code = endpoint.get("status_code")
            content_type = endpoint.get("content_type")
        else:
            continue

        if not endpoint_url or endpoint_url in seen_urls:
            continue
        seen_urls.add(endpoint_url)
        # Defence in depth: never send adaptive requests to a different origin.
        if origin_of(endpoint_url) != target_origin:
            continue

        adaptive = adaptive_check_endpoint(endpoint_url, content_type or "")
        if status_code is None:
            status_code = adaptive.get("status_code")
        if not content_type:
            content_type = adaptive.get("content_type")

        endpoint_rows.append((endpoint_url, status_code, content_type))
        adaptive_runs.append(adaptive)
        adaptive_findings.extend(adaptive.get("findings", []))

    # Combine baseline and adaptive findings while removing duplicates
    # for the same endpoint. Findings on different endpoints are preserved.
    all_findings = result.get("findings", []) + adaptive_findings
    unique_findings = []
    seen_findings = set()

    for finding in all_findings:
        title = finding.get("title", "")
        severity = finding.get("severity", "")
        description = finding.get("description", "") or ""

        # Baseline findings refer to the original target. Adaptive findings
        # include their endpoint as the first description line.
        finding_endpoint = target_url
        if description.startswith("Endpoint: "):
            finding_endpoint = description.splitlines()[0][len("Endpoint: "):].strip()
        elif finding.get("endpoint_url"):
            finding_endpoint = finding["endpoint_url"]

        parsed_endpoint = urlparse(finding_endpoint)
        endpoint_key = (
            parsed_endpoint.scheme.lower(),
            (parsed_endpoint.hostname or "").lower(),
            parsed_endpoint.port or (443 if parsed_endpoint.scheme.lower() == "https" else 80),
            parsed_endpoint.path.rstrip("/") or "/",
            parsed_endpoint.query,
        )
        finding_key = (title, severity, endpoint_key)

        if finding_key not in seen_findings:
            seen_findings.add(finding_key)
            unique_findings.append(finding)

    save_findings(scan_id, unique_findings)
    result["findings"] = unique_findings
    result["adaptive_endpoint_checks"] = len(adaptive_runs)

    connection = get_connection()
    try:
        # Replace this scan's previous endpoint and adaptive-decision records on rerun.
        connection.execute("DELETE FROM endpoints WHERE scan_id = ?", (scan_id,))
        connection.execute("DELETE FROM adaptive_test_runs WHERE scan_id = ?", (scan_id,))

        for endpoint_url, status_code, content_type in endpoint_rows:
            connection.execute("""
                INSERT INTO endpoints (scan_id, url, status_code, content_type)
                VALUES (?, ?, ?, ?)
            """, (scan_id, endpoint_url, status_code, content_type))

        for adaptive in adaptive_runs:
            connection.execute("""
                INSERT INTO adaptive_test_runs (
                    scan_id, endpoint_url, content_type, status_code,
                    profile, selected_checks, rationale
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                adaptive["endpoint_url"],
                adaptive.get("content_type"),
                adaptive.get("status_code"),
                adaptive["profile"],
                json.dumps(adaptive.get("selected_checks", [])),
                adaptive.get("rationale", ""),
            ))

        connection.execute(
            "UPDATE scans SET status = ? WHERE id = ?",
            ("completed", scan_id)
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    return {
        "scan_id": scan_id,
        "status": "completed",
        "result": result,
        "discovered_endpoint_count": len(discovered),
        "endpoints": discovered,
        "adaptive_test_count": len(adaptive_runs),
        "adaptive_decisions": [
            {
                "endpoint_url": item["endpoint_url"],
                "profile": item["profile"],
                "selected_checks": item["selected_checks"],
                "rationale": item["rationale"],
                "finding_count": len(item.get("findings", [])),
            }
            for item in adaptive_runs
        ],
        "reconnaissance_warning": recon_error
    }


# -----------------------------
# Safe retesting and comparison
# -----------------------------
@app.post("/scans/{original_scan_id}/retest")
def retest_scan(original_scan_id: int):
    connection = get_connection()

    try:
        original_scan = connection.execute(
            "SELECT id, target_url, status FROM scans WHERE id = ?",
            (original_scan_id,)
        ).fetchone()

        if original_scan is None:
            raise HTTPException(status_code=404, detail="Original scan not found")

        if original_scan["status"] != "completed":
            raise HTTPException(
                status_code=400,
                detail="Only completed scans can be retested"
            )

        before_rows = connection.execute("""
            SELECT title, severity, description, remediation,
                   risk_score, confidence, evidence
            FROM vulnerabilities
            WHERE scan_id = ?
        """, (original_scan_id,)).fetchall()

        before_findings = [dict(row) for row in before_rows]

        cursor = connection.execute(
            "INSERT INTO scans (target_url, status) VALUES (?, ?)",
            (original_scan["target_url"], "pending")
        )
        retest_scan_id = cursor.lastrowid
        connection.commit()

    finally:
        connection.close()

    try:
        retest_result = run_scan(retest_scan_id)

        connection = get_connection()
        try:
            after_rows = connection.execute("""
                SELECT title, severity, description, remediation,
                       risk_score, confidence, evidence
                FROM vulnerabilities
                WHERE scan_id = ?
            """, (retest_scan_id,)).fetchall()

            after_findings = [dict(row) for row in after_rows]

            def finding_key(finding, target_url):
                description = finding.get("description") or ""
                endpoint = target_url

                if description.startswith("Endpoint: "):
                    endpoint = description.splitlines()[0][len("Endpoint: "):].strip()
                elif finding.get("endpoint_url"):
                    endpoint = finding["endpoint_url"]

                parsed = urlparse(endpoint)
                endpoint_key = (
                    parsed.scheme.lower(),
                    (parsed.hostname or "").lower(),
                    parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
                    parsed.path.rstrip("/") or "/",
                    parsed.query,
                )

                return (
                    finding.get("title", ""),
                    finding.get("severity", ""),
                    endpoint_key,
                )

            target_url = original_scan["target_url"]

            before_map = {
                finding_key(item, target_url): item
                for item in before_findings
            }
            after_map = {
                finding_key(item, target_url): item
                for item in after_findings
            }

            resolved = [
                before_map[key]
                for key in before_map.keys() - after_map.keys()
            ]
            remaining = [
                after_map[key]
                for key in before_map.keys() & after_map.keys()
            ]
            new_findings = [
                after_map[key]
                for key in after_map.keys() - before_map.keys()
            ]

            connection.execute("""
                INSERT INTO retest_history (
                    original_scan_id,
                    retest_scan_id,
                    before_findings,
                    after_findings
                )
                VALUES (?, ?, ?, ?)
            """, (
                original_scan_id,
                retest_scan_id,
                json.dumps(before_findings),
                json.dumps(after_findings),
            ))

            connection.commit()

            return {
                "original_scan_id": original_scan_id,
                "retest_scan_id": retest_scan_id,
                "status": retest_result["status"],
                "comparison": {
                    "before_count": len(before_findings),
                    "after_count": len(after_findings),
                    "resolved_count": len(resolved),
                    "remaining_count": len(remaining),
                    "new_count": len(new_findings),
                    "resolved_findings": resolved,
                    "remaining_findings": remaining,
                    "new_findings": new_findings,
                },
            }

        finally:
            connection.close()

    except Exception:
        raise


# -----------------------------
# Adaptive test decisions
# -----------------------------
@app.get("/scans/{scan_id}/adaptive-tests")
def get_adaptive_tests(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute(
            "SELECT id FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        rows = connection.execute("""
            SELECT endpoint_url, content_type, status_code, profile,
                   selected_checks, rationale
            FROM adaptive_test_runs
            WHERE scan_id = ?
            ORDER BY id
        """, (scan_id,)).fetchall()
        decisions = []
        for row in rows:
            item = dict(row)
            try:
                item["selected_checks"] = json.loads(item["selected_checks"] or "[]")
            except (TypeError, json.JSONDecodeError):
                item["selected_checks"] = []
            decisions.append(item)
        return {"scan_id": scan_id, "total_adaptive_tests": len(decisions), "decisions": decisions}
    finally:
        connection.close()


# -----------------------------
# View discovered endpoints
# -----------------------------
@app.get("/scans/{scan_id}/endpoints")
def get_scan_endpoints(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute(
            "SELECT id FROM scans WHERE id = ?",
            (scan_id,)
        ).fetchone()

        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        rows = connection.execute("""
            SELECT id, scan_id, url, status_code, content_type
            FROM endpoints
            WHERE scan_id = ?
            ORDER BY id
        """, (scan_id,)).fetchall()

        return {
            "scan_id": scan_id,
            "total_endpoints": len(rows),
            "endpoints": [dict(row) for row in rows]
        }
    finally:
        connection.close()


# -----------------------------
# Findings
# -----------------------------
@app.get("/scans/{scan_id}/findings")
def get_scan_findings(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute(
            "SELECT id FROM scans WHERE id = ?",
            (scan_id,)
        ).fetchone()

        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        rows = connection.execute("""
            SELECT
                id,
                scan_id,
                title,
                severity,
                description,
                remediation,
                risk_score,
                confidence,
                evidence
            FROM vulnerabilities
            WHERE scan_id = ?
            ORDER BY COALESCE(risk_score, 0) DESC, id ASC
        """, (scan_id,)).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()


# -----------------------------
# Scan summary
# -----------------------------
@app.get("/scans/{scan_id}/summary")
def get_scan_summary(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute("""
            SELECT id, target_url, status, created_at
            FROM scans WHERE id = ?
        """, (scan_id,)).fetchone()

        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        rows = connection.execute("""
            SELECT severity, COUNT(*) AS total
            FROM vulnerabilities
            WHERE scan_id = ?
            GROUP BY severity
        """, (scan_id,)).fetchall()

        severity_counts = {
            "High": 0, "Medium": 0, "Low": 0, "Informational": 0
        }

        for row in rows:
            severity_counts[row["severity"]] = row["total"]

        endpoint_count = connection.execute(
            "SELECT COUNT(*) AS total FROM endpoints WHERE scan_id = ?",
            (scan_id,)
        ).fetchone()["total"]

        risk_data = connection.execute("""
            SELECT
                COALESCE(SUM(risk_score), 0) AS total_risk_score,
                COALESCE(AVG(risk_score), 0) AS average_risk_score,
                COALESCE(MAX(risk_score), 0) AS max_risk_score
            FROM vulnerabilities
            WHERE scan_id = ?
        """, (scan_id,)).fetchone()

        return {
            "scan_id": scan["id"],
            "target_url": scan["target_url"],
            "status": scan["status"],
            "created_at": scan["created_at"],
            "total_findings": sum(severity_counts.values()),
            "severity_counts": severity_counts,
            "total_endpoints": endpoint_count,
            "total_risk_score": risk_data["total_risk_score"],
            "average_risk_score": round(risk_data["average_risk_score"], 2),
            "max_risk_score": risk_data["max_risk_score"]
        }
    finally:
        connection.close()


# -----------------------------
# HTML security report
# -----------------------------
@app.get("/scans/{scan_id}/findings/view", response_class=HTMLResponse)
@app.get("/scans/{scan_id}/report/html", response_class=HTMLResponse)
def get_html_report(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute("""
            SELECT id, target_url, status, created_at
            FROM scans WHERE id = ?
        """, (scan_id,)).fetchone()

        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        findings = connection.execute("""
            SELECT
                title,
                severity,
                description,
                remediation,
                risk_score,
                confidence,
                evidence
            FROM vulnerabilities
            WHERE scan_id = ?
            ORDER BY
                CASE severity
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    WHEN 'Low' THEN 3
                    ELSE 4
                END, title
        """, (scan_id,)).fetchall()

        endpoint_count = connection.execute(
            "SELECT COUNT(*) AS total FROM endpoints WHERE scan_id = ?",
            (scan_id,)
        ).fetchone()["total"]
    finally:
        connection.close()

    severity_colors = {
        "High": "#ff7777", "Medium": "#ffd166",
        "Low": "#58b5ff", "Informational": "#48d6a0"
    }

    sections = []
    for finding in findings:
        severity = escape(str(finding["severity"] or "Informational"))
        color = severity_colors.get(severity, "#9aaac2")
        risk_score = escape(str(finding["risk_score"] or 0))
        confidence = escape(str(finding["confidence"] or "Not available"))
        evidence = escape(str(finding["evidence"] or "No evidence recorded."))

        sections.append(f"""
            <article class="finding">
                <h3>{escape(str(finding["title"] or "Untitled finding"))}</h3>
                <p><strong style="color:{color}">{severity}</strong></p>
                <p><strong>Risk Score:</strong> {risk_score}/100</p>
                <p><strong>Confidence:</strong> {confidence}</p>
                <p>{escape(str(finding["description"] or "No description provided."))}</p>
                <p><strong>Evidence:</strong> {evidence}</p>
                <p><strong>Remediation:</strong>
                {escape(str(finding["remediation"] or "No remediation provided."))}</p>
            </article>
        """)

    if not sections:
        sections.append("<p>No findings have been recorded for this scan.</p>")

    safe_target = escape(str(scan["target_url"]))
    safe_status = escape(str(scan["status"]))
    safe_created = escape(str(scan["created_at"] or "Not available"))

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>WebGuard Report - Scan {scan_id}</title>
        <style>
            body {{ font-family: Arial, sans-serif; background: #0b1120;
                color: #edf3ff; max-width: 900px; margin: 30px auto;
                padding: 20px; line-height: 1.6; }}
            header, .finding {{ background: #141e30; border: 1px solid #29364b;
                border-radius: 10px; padding: 20px; margin-bottom: 16px; }}
            h1, h2 {{ color: #58b5ff; }}
            .meta {{ overflow-wrap: anywhere; }}
            button {{ background: #58b5ff; padding: 10px 15px;
                border: 0; border-radius: 6px; cursor: pointer; }}
            @media print {{
                body {{ background: white; color: black; margin: 0; }}
                header, .finding {{ background: white; color: black; border: 1px solid #ccc; }}
                h1, h2 {{ color: #123; }}
                button {{ display: none; }}
            }}
        </style>
    </head>
    <body>
        <header>
            <h1>WebGuard Security Report</h1>
            <p><strong>Scan ID:</strong> {scan_id}</p>
            <p class="meta"><strong>Target:</strong> {safe_target}</p>
            <p><strong>Status:</strong> {safe_status}</p>
            <p><strong>Created:</strong> {safe_created}</p>
            <p><strong>Discovered endpoints:</strong> {endpoint_count}</p>
            <button onclick="window.print()">Print / Save as PDF</button>
            <p><a href="/scans/{scan_id}/endpoints">View discovered endpoints</a></p>
        </header>
        <h2>Security Findings</h2>
        {''.join(sections)}
        <footer>Generated by WebGuard. Review findings before making changes.</footer>
    </body>
    </html>
    """


# -----------------------------
# PDF security report
# -----------------------------
@app.get("/scans/{scan_id}/report/pdf")
def get_pdf_report(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute("""
            SELECT id, target_url, status, created_at
            FROM scans WHERE id = ?
        """, (scan_id,)).fetchone()

        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        findings = connection.execute("""
            SELECT title, severity, description, remediation
            FROM vulnerabilities
            WHERE scan_id = ?
            ORDER BY
                CASE severity
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    WHEN 'Low' THEN 3
                    ELSE 4
                END, title
        """, (scan_id,)).fetchall()

        endpoint_count = connection.execute(
            "SELECT COUNT(*) AS total FROM endpoints WHERE scan_id = ?",
            (scan_id,)
        ).fetchone()["total"]
    finally:
        connection.close()

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=40, leftMargin=40,
        topMargin=45, bottomMargin=45,
        title=f"WebGuard Security Report - Scan {scan_id}",
        author="WebGuard"
    )

    styles = getSampleStyleSheet()
    story = [
        Paragraph("WebGuard Security Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"<b>Scan ID:</b> {scan_id}", styles["Normal"]),
        Paragraph(f"<b>Target:</b> {escape(str(scan['target_url']))}", styles["Normal"]),
        Paragraph(f"<b>Status:</b> {escape(str(scan['status']))}", styles["Normal"]),
        Paragraph(f"<b>Created:</b> {escape(str(scan['created_at'] or 'Not available'))}", styles["Normal"]),
        Paragraph(f"<b>Discovered endpoints:</b> {endpoint_count}", styles["Normal"]),
        Spacer(1, 18),
        Paragraph("Executive Summary", styles["Heading2"])
    ]

    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for finding in findings:
        severity = str(finding["severity"] or "Informational")
        counts[severity] = counts.get(severity, 0) + 1

    data = [["Severity", "Number of Findings"]]
    for severity in ["High", "Medium", "Low", "Informational"]:
        data.append([severity, str(counts.get(severity, 0))])

    table = Table(data, colWidths=[220, 220], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183153")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke)
    ]))

    story.extend([
        table, Spacer(1, 18),
        Paragraph("Detailed Findings", styles["Heading2"])
    ])

    if not findings:
        story.append(Paragraph(
            "No findings have been recorded for this scan.", styles["Normal"]
        ))

    for index, finding in enumerate(findings, start=1):
        title = escape(str(finding["title"] or "Untitled finding"))
        severity = escape(str(finding["severity"] or "Informational"))
        description = escape(str(finding["description"] or "No description provided."))
        remediation = escape(str(finding["remediation"] or "No remediation provided."))

        story.extend([
            Paragraph(f"{index}. {title}", styles["Heading3"]),
            Paragraph(f"<b>Severity:</b> {severity}", styles["Normal"]),
            Spacer(1, 4),
            Paragraph(f"<b>Description:</b> {description}", styles["BodyText"]),
            Spacer(1, 4),
            Paragraph(f"<b>Remediation:</b> {remediation}", styles["BodyText"]),
            Spacer(1, 12)
        ])

    story.extend([
        Spacer(1, 12),
        Paragraph(
            "Generated by WebGuard. This report reflects stored findings "
            "and does not represent a complete penetration test.",
            styles["Italic"]
        )
    ])

    document.build(story)
    buffer.seek(0)

    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition":
                f'attachment; filename="webguard_scan_{scan_id}_report.pdf"'
        }
    )


# -----------------------------
# Delete scan, findings and endpoints
# -----------------------------
@app.delete("/scans/{scan_id}")
def delete_scan(scan_id: int):
    connection = get_connection()
    try:
        scan = connection.execute(
            "SELECT id FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()

        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        connection.execute(
            "DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,)
        )
        connection.execute(
            "DELETE FROM endpoints WHERE scan_id = ?", (scan_id,)
        )
        connection.execute(
            "DELETE FROM adaptive_test_runs WHERE scan_id = ?", (scan_id,)
        )
        connection.execute(
            "DELETE FROM scans WHERE id = ?", (scan_id,)
        )
        connection.commit()

        return {
            "message": "Scan, findings and endpoints deleted successfully",
            "scan_id": scan_id
        }
    except HTTPException:
        raise
    except Exception as error:
        connection.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to delete scan"
        ) from error
    finally:
        connection.close()
