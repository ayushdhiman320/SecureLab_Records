# SecureLab Records

SecureLab Records is an educational Flask application for demonstrating common web-application security weaknesses and comparing them with defensive controls. It models a lab-record portal for students, faculty, and administrators, with separate LOW and HIGH security modes backed by separate SQLite databases.

> **Safety notice:** LOW mode deliberately contains vulnerable behavior for controlled demonstrations. Run this project only on your own machine at `127.0.0.1`. Do not expose it to the internet or use it with real users, credentials, or records. LOW mode is disabled by default and should remain disabled outside a local lab.

## What it demonstrates

The application provides a side-by-side comparison of intentionally vulnerable behavior and corresponding mitigations:

| Area | LOW mode demonstration | HIGH mode control |
|---|---|---|
| Authentication and database access | SQL injection and plain-text demo passwords | Input validation, parameterized queries, and bcrypt password hashing |
| Authorization | Missing role checks and insecure direct object references | Role-based access control and record ownership/assignment checks |
| Input and uploads | Reflected/stored XSS and unrestricted uploads | Input validation, upload allow-list, size limit, and randomized filenames |
| Request and session security | Missing CSRF protection and weaker session settings | CSRF protection, hardened cookies, and security headers |
| Abuse handling and accountability | No login lockout or audit trail | Rate limiting, account lockout, and administrator audit log |
| Error handling and record integrity | Verbose errors | Generic error pages and SHA-256 upload integrity checks |

LOW and HIGH use distinct databases (`lab_low.db` and `lab_high.db`) so the demo data and credential storage for the two modes remain separate.

## Features

- Role-based portal flows for students, faculty, and administrators.
- Student lab-record upload, search, and viewing; faculty grading; and administrator user and assignment management.
- Runtime LOW/HIGH mode selection only when explicitly enabled through `ALLOW_LOW_SECURITY=true`.
- Seed script for repeatable dummy accounts, assignments, records, and uploads.
- Pytest attack demonstrations that exercise a local app and compare expected LOW/HIGH outcomes.
- Security documentation, including an OWASP/CWE mapping, threat model, risk table, and demo script.

## Technology stack

- **Language:** Python 3.10+
- **Web framework:** Flask
- **Authentication and security:** Flask-Login, Flask-WTF, Flask-Limiter, bcrypt
- **Data storage:** SQLite
- **Templates and styling:** Jinja, HTML, CSS
- **Configuration:** `python-dotenv`
- **Testing:** pytest and requests

## Getting started

### Prerequisites

- Python 3.10 or newer
- pip

### 1. Create a virtual environment and install dependencies

**Windows PowerShell**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 2. Configure local development

Optionally create a local `.env` file from the example:

```powershell
Copy-Item .env.example .env
```

```bash
cp .env.example .env
```

The example uses development-only values. Never use its secret key in a deployed application.

### 3. Initialize the demo databases

```bash
python init_db.py
```

This creates and seeds the LOW and HIGH databases with dummy data. To rebuild both databases and reset generated demo uploads, run `python init_db.py --reset`; this deletes existing database contents and files in the demo upload directories.

### 4. Run the application

Start the app in its default HIGH-only configuration:

```bash
flask run
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

To enable the LOW/HIGH selector for a local demonstration, explicitly set `ALLOW_LOW_SECURITY` before starting Flask:

**Windows PowerShell**

```powershell
$env:ALLOW_LOW_SECURITY = "true"
flask run
```

**macOS / Linux**

```bash
ALLOW_LOW_SECURITY=true flask run
```

LOW mode is intended only for controlled local demonstrations. Close the server after use and unset the variable when finished:

```powershell
Remove-Item Env:ALLOW_LOW_SECURITY
```

```bash
unset ALLOW_LOW_SECURITY
```

## Demo accounts

The seed script creates these dummy accounts. All use the demo password `Test@123`; do not reuse these credentials anywhere else.

| Role | Usernames |
|---|---|
| Administrator | `admin1` |
| Faculty | `faculty1`, `faculty2` |
| Student | `student1`, `student2`, `student3`, `student4` |

The seed data assigns `student1` and `student2` to `faculty1`, and `student3` and `student4` to `faculty2`.

## Tests

The attack test suite starts a local server by default and refuses a non-localhost `--base-url`. It resets both demo databases and upload directories before and after the test session; back up any local demo data you want to keep.

```bash
pytest tests/attack_tests.py --level low -s
pytest tests/attack_tests.py --level high -s
```

LOW tests expect the demonstrations to succeed; HIGH tests expect the corresponding controls to block them. Use only the bundled test app and dummy data.

## Project documentation

- [Project setup and manual testing guide](project_context.md)
- [Demo script](docs/demo_script.md)
- [OWASP Top 10 and CWE mapping](docs/owasp_mapping.md)
- [Threat model](docs/threat_model.md)
- [Risk table](docs/risk_table.md)

## Data and repository hygiene

SQLite databases, local environment files, runtime logs, and generated uploads are excluded from Git by `.gitignore`. Run the initialization script to recreate the dummy data locally. Do not commit real records, credentials, audit logs, or uploaded files.

## Disclaimer

This project is a teaching and demonstration tool, not a production-ready records system or a substitute for a professional security assessment. The HIGH mode illustrates selected defensive controls; it does not guarantee that the application is free of vulnerabilities.
