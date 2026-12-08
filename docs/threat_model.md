# STRIDE Threat Model — SecureLab Records

## Key Assets
1. User credentials and session cookies (`users` table, Flask `session`)
2. Student lab records and uploaded files (`records` table, `uploads_low/`, `uploads_high/`)
3. Grades and faculty remarks (`marks`, `remarks`, `graded_by`)
4. Security audit trail (`audit_log` table, `logs/audit.log`)

## STRIDE Threat Table

| Category | Threat in SecureLab Records | LOW Mode Exposure | HIGH Mode Mitigation |
|---|---|---|---|
| **S — Spoofing** | Attacker bypasses login or hijacks session cookies to impersonate `admin1` or `faculty1`. | SQL injection in `/login` (`' OR '1'='1' --`, `admin1'--`), plain-text password storage, no rate limit/lockout, cookies missing `HttpOnly`/`SameSite`. | Parameterized queries, `validate_username()`, `bcrypt` password hashing, 5/min IP rate limit + 15-min account lockout, `HttpOnly` + `SameSite=Lax` + 30-min session timeout. |
| **T — Tampering** | Student alters another student's grade via CSRF, modifies uploaded files, or traverses upload paths. | No CSRF tokens on `/faculty/grade/<id>` or `/admin/users`; raw upload filenames allow `../../evil.txt` inside `uploads_low/`. | Flask-WTF CSRF tokens on all POSTs, `secure_filename()` + UUID stored names in `uploads_high/`, SHA-256 integrity verification on view. |
| **R — Repudiation** | Attacker or insider performs unauthorized actions (failed logins, grade edits, user creation) with no trace. | `audit_log` table is unused; no log file written. | All security-relevant events written to `audit_log` table and `logs/audit.log`; Admin `/admin/audit` page with filters and denial counts. |
| **I — Information Disclosure** | Student dumps `users` table via search SQLi, reads other students' records (IDOR), or views stack traces. | `UNION SELECT` in `/student/search`, no ownership check on `/record/<id>`, verbose SQL/Python stack traces on errors, no `Cache-Control: no-store`. | Parameterized search + allow-list validation, SQL ownership/assignment checks on `/record/<id>`, generic 403/404/500 pages, `Cache-Control: no-store` on authenticated responses. |
| **D — Denial of Service** | Attacker floods `/login` with brute-force attempts or uploads huge files to exhaust disk space. | Unlimited login attempts; `MAX_CONTENT_LENGTH = None` allows unbounded uploads. | Flask-Limiter (`5 per minute` on POST `/login`), 15-minute lockout after 5 failures, `MAX_CONTENT_LENGTH = 2 MB` on uploads. |
| **E — Elevation of Privilege** | Student accesses `/admin/users` or `/faculty` directly, or executes uploaded scripts. | No `@role_required` checks; `shell.php` accepted and served from `/uploads_low/`. | `@role_required(...)` returning `403` + audit entry, `.pdf/.txt/.png` allow-list, files stored outside static root and served with `as_attachment=True`. |
