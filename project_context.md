# SecureLab Records — Teammate Setup & Complete Manual Testing Guide

> **WARNING:** **Security: LOW mode is deliberately vulnerable.** Run on `localhost` (`127.0.0.1`) only. Never deploy this application with `ALLOW_LOW_SECURITY=true`.

---

## 1. Prerequisites
- **Python 3.10+** installed (verify with `python --version`)
- **Git** (if cloning) or the project folder unzipped to your machine

---

## 2. Installation & Database Setup

Open a terminal in the project root folder (`SecureLab_Records/`) and run:

### Windows (PowerShell)
```powershell
# 1. Create a virtual environment
python -m venv .venv

# 2. Activate the virtual environment
.venv\Scripts\Activate.ps1

# 3. Install all required packages
pip install -r requirements.txt

# 4. (Optional) Create local .env from template
copy .env.example .env

# 5. Create and seed both SQLite databases (lab_low.db and lab_high.db)
python init_db.py --reset
```

### macOS / Linux (Bash)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python init_db.py --reset
```

*(Note: You can re-run `python init_db.py --reset` anytime to wipe test payloads, clear lockouts, and restore the clean dummy seed data.)*

---

## 3. Dummy Demo Credentials

All seeded users use dummy data and the password **`Test@123`**:

| Role | Username(s) | Password | Notes |
|---|---|---|---|
| Admin | `admin1` | `Test@123` | Full access, user/assignment management, audit log (HIGH) |
| Faculty | `faculty1`, `faculty2` | `Test@123` | `faculty1` → `student1`, `student2`; `faculty2` → `student3`, `student4` |
| Student | `student1`, `student2`, `student3`, `student4` | `Test@123` | Upload, view, and search own records |

---

## 4. How to Run the Application

### Mode A: Default / HIGH-Only Mode
Without `ALLOW_LOW_SECURITY=true`, the **Security: LOW** button is hidden and unreachable:
```powershell
.venv\Scripts\flask.exe run
```

### Mode B: Switchable Mode (LOW + HIGH for Testing)
To enable the runtime **Security: LOW** switch on the start page:

**Windows (PowerShell):**
```powershell
$env:ALLOW_LOW_SECURITY="true"
.venv\Scripts\flask.exe run
```

**macOS / Linux:**
```bash
ALLOW_LOW_SECURITY=true flask run
```

Open **`http://127.0.0.1:5000/`** in your browser.

---

## 5. Manual Verification — Security: LOW Mode (Vulnerable)

1. On `http://127.0.0.1:5000/`, click **Security: LOW (vulnerable, local only)**.
2. Confirm the top banner turns **RED**: `SECURITY LEVEL: LOW - VULNERABLE (LOCAL DEMO ONLY)`.

Run through each test below:

### Test 1: SQL Injection in Login + Verbose SQL Error
1. On `/login`, enter:
   - **Username:** `'`
   - **Password:** `x`
   - **Expected:** Raw SQLite syntax error and full SQL query are displayed on screen.
2. Now enter:
   - **Username:** `' OR '1'='1' --`
   - **Password:** `anything`
   - **Expected:** Logged in without knowing any password. Click **Logout**.
3. Now enter:
   - **Username:** `admin1'--`
   - **Password:** `anything`
   - **Expected:** Logged in directly as `admin1`. Click **Logout**.

### Test 2: Broken Access Control (Missing Role Checks)
1. Log in as **`student1`** / **`Test@123`**.
2. Manually navigate to `http://127.0.0.1:5000/admin/users` → **Expected:** Loads (`200 OK`) — a student can view and create admin/faculty/student users.
3. Manually navigate to `http://127.0.0.1:5000/faculty` → **Expected:** Loads (`200 OK`) — a student can view and grade all records.

### Test 3: IDOR (Insecure Direct Object Reference)
1. Still logged in as **`student1`**, note your dashboard only lists records `#1` and `#2`.
2. Navigate to `http://127.0.0.1:5000/record/3` → **Expected:** Loads `student2`'s record (**Lab 01: Process Isolation**).

### Test 4: Search SQL Injection (`UNION SELECT`) + Plain-Text Passwords
1. Go to **Search Records** (`http://127.0.0.1:5000/student/search`).
2. Search for:
   ```sql
   ' UNION SELECT id, username, password, role, full_name FROM users --
   ```
   - **Expected:** The results table dumps the entire `users` table, exposing every username, role, and **plain-text password (`Test@123`)**.

### Test 5: Reflected & Stored XSS
1. **Reflected XSS:** On **Search Records**, search for:
   ```html
   <script>alert('Reflected XSS')</script>
   ```
   - **Expected:** A browser alert popup appears.
2. **Stored XSS:** Go to `http://127.0.0.1:5000/faculty/grade/1`, enter marks `95` and remarks `<script>alert('Stored XSS')</script>`, and click **Save Grade**.
3. Visit **Dashboard** (`/student`) or `/record/1` → **Expected:** Alert popup fires from the stored remark.

### Test 6: Unrestricted File Upload & Path Traversal
1. Create a small dummy file named `shell.php` containing `<?php echo "test"; ?>`.
2. Go to **Upload Record** (`/student/upload`), enter a title, upload `shell.php` → **Expected:** Accepted and saved under `uploads_low/files/student/shell.php`. Click **Direct URL** on the record page to see it served from `/uploads_low/...`.
3. **Path Traversal (`../../evil.txt`):** Browsers strip `../` from file inputs, so run this in a second terminal while Flask is running:
   ```powershell
   .venv\Scripts\python.exe -c "import requests; s=requests.Session(); s.get('http://127.0.0.1:5000/set-level/low'); s.post('http://127.0.0.1:5000/login', data={'username':'student1','password':'Test@123'}); r=s.post('http://127.0.0.1:5000/student/upload', data={'title':'Traversal'}, files={'file':('../../evil.txt', b'pwned inside sandbox')}); print('Status:', r.status_code)"
   ```
   - **Expected:** `Status: 302`, and `uploads_low/evil.txt` is created outside `uploads_low/files/student/` (contained within the `uploads_low/` sandbox).

### Test 7: Missing CSRF Protection
In a second terminal, submit a grade change without any CSRF token:
```powershell
.venv\Scripts\python.exe -c "import requests; s=requests.Session(); s.get('http://127.0.0.1:5000/set-level/low'); s.post('http://127.0.0.1:5000/login', data={'username':'faculty1','password':'Test@123'}); r=s.post('http://127.0.0.1:5000/faculty/grade/1', data={'marks':'88','remarks':'No CSRF needed'}, allow_redirects=False); print('Status:', r.status_code)"
```
- **Expected:** `Status: 302` (grade updated without a CSRF token).

### Test 8: Weak Session Cookies & Missing Security Headers
1. Open Browser DevTools (`F12`) → **Application → Cookies** → `session` cookie has **no `HttpOnly`** and **no `SameSite`**.
2. Open **Network** tab → refresh any page → check **Response Headers** → **no** `X-Frame-Options`, `X-Content-Type-Options`, or `Content-Security-Policy`.

### Test 9: No Brute-Force Protection
1. Log out, then try logging in as `student1` with a wrong password **6+ times in a row** → **Expected:** Never blocked or locked out. Logging in with `Test@123` immediately works.

### Test 10: Verbose Stack Trace & No Audit Logging
1. Visit `http://127.0.0.1:5000/trigger-error` → **Expected:** Full Python `Traceback` is leaked to the browser.
2. Check `lab_low.db` (`audit_log` table has 0 rows).

---

## 6. Manual Verification — Security: HIGH Mode (Hardened)

First, reset the databases to clean up any LOW-mode test payloads:
```powershell
.venv\Scripts\python.exe init_db.py --reset
```

1. Go to **Mode Select** (`http://127.0.0.1:5000/`) and click **Security: HIGH (hardened)**.
2. Confirm the top banner turns **GREEN**: `SECURITY LEVEL: HIGH - HARDENED`.

Verify every control below:

### Test 1: SQLi Blocked on Login
- On `/login`, try `' OR '1'='1' --` and `admin1'--` → **Expected:** Rejected with generic `Invalid credentials.`.

### Test 2: RBAC & IDOR Blocked
1. Log in as **`student1`** / **`Test@123`**.
2. Visit `/admin/users` → **Expected:** Custom **403 Access Denied** page.
3. Visit `/faculty` → **Expected:** Custom **403 Access Denied** page.
4. Visit `/record/3` (`student2`'s record) → **Expected:** Custom **403 Access Denied** page.
5. Visit `/record/1` (your own record) → **Expected:** Loads normally and shows green badge **Integrity OK**.

### Test 3: Search SQLi & XSS Blocked
1. Go to **Search Records** (`/student/search`).
2. Search `' UNION SELECT id, username, password, role, full_name FROM users --` → **Expected:** Rejected (`Search query contains invalid characters...`); no data leaked.
3. Search `<script>alert(1)</script>` → **Expected:** Rejected/escaped; no alert popup.

### Test 4: Strict File Upload & Integrity
1. Go to **Upload Record** (`/student/upload`) and try uploading `shell.php` → **Expected:** Rejected (`Invalid file type. Allowed extensions: pdf, txt, png.`).
2. Upload a valid `.txt`, `.pdf`, or `.png` file (≤ 2 MB) → **Expected:** Saved with a random UUID filename in `uploads_high/`.
3. Visit `/uploads_low/lab01_permissions.txt` → **Expected:** **404 Not Found**.

### Test 5: Hardened Cookies & Security Headers
1. Open DevTools (`F12`) → **Application → Cookies** → `session` cookie has **`HttpOnly`** and **`SameSite=Lax`**.
2. Open **Network** → Response Headers → verify `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `Referrer-Policy`, and `Cache-Control: no-store`.

### Test 6: Custom 500 Error Page (No Stack Trace)
- Visit `http://127.0.0.1:5000/trigger-error` → **Expected:** Generic **500 — Internal Server Error** page with no Python traceback.

### Test 7: CSRF Enforcement
In a second terminal, attempt a POST without a CSRF token:
```powershell
.venv\Scripts\python.exe -c "import re, requests; s=requests.Session(); p=s.get('http://127.0.0.1:5000/login').text; t=re.search(r'name=\"csrf_token\" value=\"([^\"]+)\"', p).group(1); s.post('http://127.0.0.1:5000/login', data={'username':'faculty1','password':'Test@123','csrf_token':t}); r=s.post('http://127.0.0.1:5000/faculty/grade/1', data={'marks':'88','remarks':'test'}); print('Status:', r.status_code)"
```
- **Expected:** `Status: 400` (Bad Request — CSRF token missing).

### Test 8: Rate Limiting & Account Lockout
1. Log out, then submit **6 wrong login attempts** in a row on `/login` → **Expected:** Returns **429 Too Many Requests** after 5 attempts/minute (and 5 failed attempts on an account lock it for 15 minutes).

### Test 9: Admin Audit Log, Password Policy & Forced First-Login Change
1. *(If rate-limited, wait 60 seconds or restart Flask; reset DBs if needed with `python init_db.py --reset`.)*
2. Log in as **`admin1`** / **`Test@123`**.
3. Open **Audit Log** (`/admin/audit`) → **Expected:** Shows `ACCESS_DENIED`, `LOGIN_FAIL`, and `LOGIN_SUCCESS` events with counts and action/username/date filters. Also verify `logs/audit.log` exists on disk.
4. Go to **Users** (`/admin/users`) and try creating a user with password `weak` → **Expected:** Rejected by password policy (min 8 chars, upper, lower, digit, symbol).
5. Create a user `student5` with password `Init@1234`, log out, and log in as `student5` → **Expected:** Redirected to `/change-password` and forced to set a new password before accessing the dashboard.

---

## 7. Automated Attack Tests & Security Scanners

### Automated Pytest Suite (14 Tests)
```powershell
# Run against LOW mode (expects all 14 attacks to succeed -> 14 passed)
.venv\Scripts\pytest.exe tests/attack_tests.py --level low -s

# Run against HIGH mode (expects all 14 attacks to be blocked -> 14 passed)
.venv\Scripts\pytest.exe tests/attack_tests.py --level high -s
```

### Static Analysis (Bandit)
```powershell
pip install bandit
bandit -r . -x .venv,tests
```

### Dynamic Scan (OWASP ZAP Baseline via Docker)
With Flask running on `http://127.0.0.1:5000`:
```powershell
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5000
```
