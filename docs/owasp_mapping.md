# OWASP Top 10 (2021) & CWE Mapping

| # | Vulnerability | OWASP Top 10 (2021) | Primary CWE(s) | Where Demonstrated in Code |
|---|---|---|---|---|
| 1 | SQL Injection in Login | A03:2021 — Injection | CWE-89 (SQL Injection) | `app.py` (`/login` LOW branch) |
| 2 | SQL Injection in Record Search | A03:2021 — Injection | CWE-89 (SQL Injection) | `security.py` (`run_search` LOW branch) |
| 3 | Broken Access Control (Missing Role Check) | A01:2021 — Broken Access Control | CWE-862 (Missing Authorization) | `security.py` (`role_required` LOW branch) |
| 4 | IDOR on `/record/<id>` | A01:2021 — Broken Access Control | CWE-639 (Authorization Bypass Through User-Controlled Key) | `security.py` (`check_ownership` LOW branch) |
| 5 | Plain-Text Passwords | A02:2021 — Cryptographic Failures | CWE-256 (Plaintext Storage of a Password) | `init_db.py`, `security.py` (`hash_password`, `verify_password`) |
| 6 | Unrestricted File Upload & Path Traversal | A04:2021 — Insecure Design / A05:2021 — Security Misconfiguration | CWE-434 (Unrestricted Upload), CWE-22 (Path Traversal) | `security.py` (`save_upload`), `app.py` (`/uploads_low/`) |
| 7 | Weak Session Management | A07:2021 — Identification and Authentication Failures | CWE-1004 (`HttpOnly`), CWE-1275 (`SameSite`), CWE-613 (Session Expiration) | `app.py` (`apply_level_controls`) |
| 8 | No Brute-Force Protection | A07:2021 — Identification and Authentication Failures | CWE-307 (Improper Restriction of Excessive Authentication Attempts) | `app.py` (`/login`), `security.py` (`record_failed_login`) |
| 9 | Missing CSRF Protection | A01:2021 — Broken Access Control | CWE-352 (Cross-Site Request Forgery) | `app.py` (`apply_level_controls` / `csrf.protect()`) |
| 10 | Reflected & Stored XSS | A03:2021 — Injection | CWE-79 (Cross-site Scripting) | `templates/search.html`, `templates/student_dashboard.html`, `templates/record_view.html` |
| 11 | No Audit Logging | A09:2021 — Security Logging and Monitoring Failures | CWE-778 (Insufficient Logging) | `security.py` (`write_audit_log`), `app.py` (`/admin/audit`) |
| 12 | Verbose Error Messages | A05:2021 — Security Misconfiguration | CWE-209 (Generation of Error Message Containing Sensitive Information) | `app.py` (`unhandled_exception`, `/login`) |
| 13 | Missing Security Headers | A05:2021 — Security Misconfiguration | CWE-693 (Protection Mechanism Failure) | `app.py` (`apply_security_headers`) |
