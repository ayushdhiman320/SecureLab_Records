# Risk Assessment Table — SecureLab Records

Risk rating uses qualitative **Likelihood × Impact** (`Low`, `Medium`, `High`, `Critical`).

| # | Weakness (LOW Mode) | Likelihood | Impact | Risk Rating | Control Implemented (HIGH Mode) |
|---|---|---|---|---|---|
| 1 | SQL Injection in Login | High | Critical | **Critical** | Parameterized SQL (`?`), `validate_username()` allow-list |
| 2 | SQL Injection in Record Search | High | Critical | **Critical** | Parameterized `LIKE` query (`?`), `validate_search_query()` allow-list |
| 3 | Broken Access Control (Missing Role Checks) | High | High | **High** | `@role_required(...)` decorator returning `403` + `ACCESS_DENIED` audit log |
| 4 | Insecure Direct Object Reference (IDOR) | High | High | **High** | Ownership/assignment enforcement in SQL (`check_ownership()`) |
| 5 | Plain-Text Passwords | Medium | Critical | **High** | Per-user salted `bcrypt` hashing + password complexity policy + forced first-login change |
| 6 | Unrestricted File Upload & Path Traversal | High | High | **High** | `.pdf/.txt/.png` allow-list, 2 MB cap, `secure_filename()`, UUID names outside static root, SHA-256 integrity check |
| 7 | Weak Session Cookies & No Timeout | Medium | High | **High** | `HttpOnly`, `SameSite=Lax`, 30-min `PERMANENT_SESSION_LIFETIME`, cleared on logout/level switch |
| 8 | No Brute-Force Protection | High | Medium | **High** | Flask-Limiter (`5/minute` per IP) + 15-min lockout after 5 failed attempts + generic error |
| 9 | Missing CSRF Protection | Medium | High | **High** | Flask-WTF `CSRFProtect` enforced on all state-changing requests |
| 10 | Reflected & Stored XSS | High | High | **High** | Jinja2 autoescaping (no `|safe`), `Content-Security-Policy` header |
| 11 | No Audit Logging | Medium | Medium | **Medium** | Dual DB + `logs/audit.log` recording and Admin `/admin/audit` viewer |
| 12 | Verbose Errors / Stack Trace Leakage | Medium | Medium | **Medium** | Custom `403`/`404`/`500` templates; tracebacks logged server-side only |
| 13 | Missing Security Headers | Medium | Medium | **Medium** | `X-Content-Type-Options`, `X-Frame-Options`, `CSP`, `Referrer-Policy`, `Cache-Control: no-store` |
