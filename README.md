# WebGuard
## AI-Assisted Adaptive Web Security Platform

WebGuard is an academic web security assessment prototype developed using Python and FastAPI. It performs reconnaissance, endpoint discovery, adaptive security-header checks, risk prioritization, evidence collection, remediation guidance, retesting, and report generation.

**Authorized use only:** Scan only applications you own or have explicit permission to test. Use an isolated lab environment for security testing.

## 1. Project Objectives

- Perform basic web reconnaissance.
- Discover application endpoints and resources.
- Classify endpoints according to their response characteristics.
- Select security checks based on endpoint type.
- Identify missing security-related HTTP headers.
- Assign severity, risk scores, and confidence levels.
- Collect evidence and provide remediation recommendations.
- Preserve scan history and support retesting.
- Generate PDF and HTML reports.

## 2. Technologies Used

- Python
- FastAPI
- Uvicorn
- SQLite
- Requests
- HTML and CSS
- Docker (for the Juice Shop testing environment)

## 3. System Architecture

The application follows this general workflow:

1. User submits an authorized target URL.
2. Reconnaissance collects HTTP response information.
3. Endpoint discovery identifies available resources.
4. Adaptive logic classifies discovered endpoints.
5. Relevant security checks are selected.
6. Findings are assessed and prioritized.
7. Results are stored in SQLite.
8. Dashboard and reports present the assessment results.
9. Retesting creates a new scan and compares its findings with the original scan.

## 4. Adaptive Scanning Profiles

WebGuard uses deterministic rule-based endpoint classification.

| Endpoint type | Adaptive profile |
|---|---|
| HTML page | html_page |
| JSON API | json_api |
| Redirect | redirect |
| Other resource | other_resource |

### HTML checks
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- HTTPS HSTS applicability

### JSON API checks
- X-Content-Type-Options
- Cache-Control

### Redirect checks
- Redirect status
- Location header

### Other resource checks
- X-Content-Type-Options
- Cache-Control metadata selection

**Important:** Adaptive selection is a deterministic rule-based prototype. It is not a trained AI or machine-learning model.

## 5. Vulnerability Assessment

The current scanner checks selected HTTP security-header configurations.

| Security header | Default severity |
|---|---|
| Content-Security-Policy | Medium |
| X-Content-Type-Options | Low |
| X-Frame-Options | Low |
| Strict-Transport-Security | Low |
| Referrer-Policy | Low |

HSTS applicability is restricted to HTTPS responses.

The absence of a security header is an indication of a configuration weakness, not proof that an application is exploitable.

## 6. Risk Prioritization

WebGuard assigns numerical risk scores according to its configured severity mapping.

| Severity | Risk score |
|---|---:|
| High | 90 |
| Medium | 60 |
| Low | 30 |
| Informational | 10 |

Findings also include confidence information, evidence, descriptions, and remediation recommendations.

These scores are prototype prioritization values, not a formal CVSS assessment.

## 7. Retesting

WebGuard provides a retesting workflow:

1. Select a previously completed scan.
2. Start a retest using the original target.
3. A new scan record is created.
4. The new findings are compared with the original findings.
5. Resolved, remaining, and new findings are calculated.
6. The comparison is saved in the database.

The retest persistence and unchanged-findings scenario were verified. A separate test in which an actual vulnerability is fixed and then confirmed resolved remains a further validation task.

## 8. Database

WebGuard uses SQLite for persistent storage.

The project database includes records for:

- Scans
- Vulnerabilities
- Discovered endpoints
- Adaptive test runs
- Retest history

The database preserves assessment information between application sessions.

## 9. Dashboard and Reporting

Implemented application features include:

- Security dashboard
- Scan history
- Findings view
- Risk and severity information
- Evidence and remediation details
- PDF report export
- HTML report export
- Scan deletion
- Scan rescan
- Retesting and comparison history

## 10. Installation and Execution on Windows

Open PowerShell and navigate to the project directory:

```powershell
cd C:\Users\aliaw\WebGuard
```

Use the existing virtual environment.

Check the main application syntax:

```powershell
.\.venv\Scripts\python.exe -m py_compile main.py
```

Start the FastAPI development server:

```powershell
.\.venv\Scripts\python.exe -m uvicorn main:app --reload
```

Open these addresses in your browser:

- Application: http://127.0.0.1:8000/
- API documentation: http://127.0.0.1:8000/docs

Keep the PowerShell server window open while using WebGuard. Press Ctrl+C to stop the server.

## 11. Testing and Evaluation

### Positive controlled tests

Four controlled endpoints were tested:

| Test | Expected profile | Result |
|---|---|---|
| HTML | html_page | Passed |
| JSON API | json_api | Passed |
| Redirect | redirect | Passed |
| Other resource | other_resource | Passed |

Result: 4 out of 4 tests passed.

### Negative controlled tests

Three endpoints with the relevant security headers configured were tested:

| Test | Expected findings | Result |
|---|---:|---|
| Secure HTML | 0 | Passed |
| Secure JSON API | 0 | Passed |
| Secure resource | 0 | Passed |

Result: 3 out of 3 tests passed.

### Ground-truth test metrics

The controlled positive tests produced:

- True Positives: 7
- False Positives: 0
- False Negatives: 0
- Precision: 100%
- Recall: 100%
- F1-score: 100%
- Profile accuracy: 100%

These results apply only to the four controlled test cases. Expected findings were defined from the implemented scanner rules, so these figures must not be presented as independently validated real-world accuracy.

### Fixed versus Adaptive evaluation

The recorded evaluation used four Juice Shop endpoints.

| Metric | Fixed scanning | Adaptive scanning |
|---|---:|---:|
| Total checks | 16 | 11 |
| Findings | 8 | 3 |
| Total execution time | 0.175 sec | 0.183 sec |
| Average execution time | 0.044 sec | 0.046 sec |

Adaptive scanning reduced the selected checks by 31.25% in this experiment.

The recorded adaptive execution time was slightly higher. Therefore, this experiment does not demonstrate a speed improvement.

Different check-selection strategies can produce different findings because their selected checks differ.

## 12. Important Limitations

- The adaptive selection mechanism is rule-based, not a trained AI model.
- The scanner focuses on selected HTTP security-header and response-metadata checks.
- It is not a comprehensive penetration-testing tool.
- Missing headers do not automatically prove an exploitable vulnerability.
- Controlled test results do not establish independent real-world detection accuracy.
- Retesting has been verified for unchanged findings; an actual fixed-vulnerability scenario requires additional validation.
- Performance results are based on a small controlled experiment.
- Advanced integrations such as Nmap, OWASP ZAP, and Burp Suite should not be assumed to be active unless separately implemented and verified.

## 13. Project Files

| File | Purpose |
|---|---|
| main.py | FastAPI application and routes |
| scanner.py | Security checks and adaptive scanning |
| recon.py | Reconnaissance and endpoint discovery |
| database.py | Database operations |
| evaluation.py | Fixed versus adaptive evaluation |
| evaluation_metrics.py | Evaluation metric calculations |
| ground_truth_evaluation.py | Controlled test definitions |
| run_ground_truth_tests.py | Positive controlled test runner |
| run_negative_tests.py | Negative controlled test runner |
| webguard.db | SQLite project database |

## 14. Final Submission Checklist

- [x] FastAPI application implemented
- [x] Reconnaissance and endpoint discovery
- [x] Adaptive endpoint classification
- [x] Security-header checks
- [x] Risk prioritization
- [x] Evidence and remediation guidance
- [x] Dashboard and scan history
- [x] PDF and HTML reports
- [x] Delete and rescan functionality
- [x] Retest comparison and persistence
- [x] Fixed versus adaptive evaluation
- [x] Four positive controlled tests passed
- [x] Three negative controlled tests passed
- [ ] Final end-to-end verification
- [x] Screenshots for project demonstration
- [ ] Final report and viva preparation

## 15. Team

- Muhammad Awais Ali
- Abdul Ahad

## 16. Conclusion

WebGuard demonstrates a rule-based adaptive approach to web security assessment. It combines reconnaissance, endpoint classification, selected security checks, risk prioritization, remediation guidance, persistent storage, retesting, and reporting in a single academic prototype.

The project provides a foundation for future improvements such as broader vulnerability coverage, independent benchmark datasets, more extensive validation, and machine-learning-based test selection.
