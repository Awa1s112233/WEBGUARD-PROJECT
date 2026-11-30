WebGuard adaptive testing patch

Files:
- main.py: adds adaptive-test persistence and API route /scans/{scan_id}/adaptive-tests; integrates endpoint-specific checks into the existing scan workflow.
- scanner.py: adds adaptive_check_endpoint(), a deterministic, rule-based passive checker.
- recon.py: same discovery implementation supplied by the user; included for convenience and not intentionally changed.

Apply safely:
1. Stop the running Uvicorn server with Ctrl+C.
2. Make a copy of your current main.py and scanner.py before replacing them.
3. Copy the patched main.py and scanner.py into your existing WebGuard project folder. Keep your existing database.py and other project files. recon.py can remain unchanged; the included copy is provided only for completeness.
4. Start the app using your usual command and open /docs.
5. Create/run a scan against your local authorized lab.
6. Open GET /scans/{scan_id}/adaptive-tests to see the saved per-endpoint test profiles, selected checks, and reasons.
7. Verify dashboard, findings, PDF/HTML reports, delete, and rescan.

Notes:
- The database table is created with CREATE TABLE IF NOT EXISTS; existing tables and scan history are not dropped.
- Adaptive checks only run for discovered endpoints matching the target's scheme/hostname/port. Redirect responses are recorded but not followed.
- This is a rule-based adaptive prototype, not an AI model or a complete penetration-testing scanner.
- HTML endpoints get browser-facing security-header checks. JSON endpoints get X-Content-Type-Options and Cache-Control checks. Redirects get metadata-only recording. Other content gets a limited generic header check.
- Findings from endpoint checks are added to the existing findings store. A full retest is still required in the user's local environment before treating the patch as complete.
