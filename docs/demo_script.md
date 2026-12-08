# 5-Minute Live Demo Script — SecureLab Records

## Setup Before Presenting
```powershell
.venv\Scripts\python.exe init_db.py --reset
$env:ALLOW_LOW_SECURITY="true"
.venv\Scripts\flask.exe run
```
Open `http://127.0.0.1:5000/` in your browser.

---

## Part 1: LOW Mode Attacks (Minutes 0:00 – 2:30)
1. **Switch to LOW Mode:** Click **Security: LOW (vulnerable, local only)** → confirm the red banner `SECURITY LEVEL: LOW - VULNERABLE`.
2. **SQLi Login Bypass:** On `/login`, enter username `' OR '1'='1' --` and password `x` → logged in without a password. Click **Logout**.
3. **Broken Access Control & IDOR:** Log in as `student1` / `Test@123`.
   - Visit `/admin/users` → loads `200 OK` (student sees admin panel).
   - Visit `/record/3` → loads `student2`'s record (IDOR).
4. **Search SQLi (`UNION SELECT`) & Reflected XSS:** Go to **Search Records** (`/student/search`):
   - Search `' UNION SELECT id, username, password, role, full_name FROM users --` → dumps `users` table including plain-text `Test@123` passwords.
   - Search `<script>alert('XSS')</script>` → triggers browser alert popup.
5. **Unrestricted File Upload:** Go to **Upload Record**, upload a dummy `shell.php` → accepted (`uploads_low/files/student/shell.php`).
6. **Verbose Error:** Visit `/trigger-error` → full Python stack trace displayed.

---

## Part 2: HIGH Mode Verification (Minutes 2:30 – 5:00)
1. **Switch to HIGH Mode:** Go to **Mode Select** (`/`) → click **Security: HIGH (hardened)** → banner turns green (`SECURITY LEVEL: HIGH - HARDENED`).
2. **SQLi Blocked:** Try `' OR '1'='1' --` on `/login` → rejected with generic `Invalid credentials.`.
3. **RBAC & IDOR Blocked:** Log in as `student1` / `Test@123`.
   - Visit `/admin/users` → custom **403 Access Denied** page.
   - Visit `/record/3` → **403 Access Denied**.
   - Visit `/record/1` → shows **Integrity OK** (SHA-256 verified).
4. **Search & Upload Hardened:**
   - Search `' UNION SELECT ...` or `<script>alert(1)</script>` → rejected by allow-list validation.
   - Upload `shell.php` → rejected (`Invalid file type. Allowed extensions: pdf, txt, png.`).
5. **Custom Error Page & Headers:** Visit `/trigger-error` → generic `500 Internal Server Error` (no traceback). Show `X-Frame-Options: DENY` and `Content-Security-Policy` in Browser DevTools → Network.
6. **Admin Audit Log:** Log out, log in as `admin1` / `Test@123`, and open **Audit Log** (`/admin/audit`) → show `ACCESS_DENIED`, `LOGIN_FAIL`, and `LOGIN_SUCCESS` events with counts and filters.
