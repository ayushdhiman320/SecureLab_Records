# Test Payloads Used in SecureLab Records

All payloads below are for **local educational demonstration only** against `localhost`.

| Category | Payload | Purpose |
|---|---|---|
| Login SQLi (OR) | `' OR '1'='1' --` | Bypass authentication in LOW mode |
| Login SQLi (Comment) | `admin1'--` | Log in as `admin1` without password in LOW mode |
| Search SQLi (UNION) | `' UNION SELECT id, username, password, role, full_name FROM users --` | Dump `users` table via search in LOW mode |
| Reflected / Stored XSS | `<script>alert(1)</script>` | Test unescaped rendering in search and grading remarks |
| Unrestricted Upload | `shell.php` (`<?php echo 'test'; ?>`) | Verify extension allow-list in HIGH mode |
| Path Traversal Upload | `../../evil.txt` | Verify `uploads_low/` sandbox traversal vs `secure_filename()` + UUID in HIGH mode |
| CSRF Bypass | `POST /faculty/grade/1` without `csrf_token` | Verify Flask-WTF CSRF enforcement in HIGH mode |
| Brute Force | 20 sequential wrong logins on `student2` | Verify Flask-Limiter (429) and 5-attempt account lockout in HIGH mode |
