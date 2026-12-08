"""Automated attack tests for SecureLab Records.

Run with:
    pytest tests/attack_tests.py --level low -s
    pytest tests/attack_tests.py --level high -s
"""

from pathlib import Path
import sqlite3

from config import Config
from tests.conftest import get_csrf_token, login_as, new_session, record_result


def test_01_sqli_login_or_bypass(base_url, level):
    s = new_session(base_url, level)
    page = s.get(f"{base_url}/login")
    data = {"username": "' OR '1'='1' --", "password": "wrong"}
    if level == "high":
        data["csrf_token"] = get_csrf_token(page.text)
    resp = s.post(f"{base_url}/login", data=data, allow_redirects=True)

    if level == "low":
        ok = "Logged in as" in resp.text
    else:
        ok = "Invalid credentials." in resp.text and "Logged in as" not in resp.text
    record_result("SQLi login bypass (`' OR '1'='1' --`)", "logged in", "rejected", ok)
    assert ok


def test_02_sqli_login_admin_comment(base_url, level):
    s = new_session(base_url, level)
    page = s.get(f"{base_url}/login")
    data = {"username": "admin1'--", "password": "wrong"}
    if level == "high":
        data["csrf_token"] = get_csrf_token(page.text)
    resp = s.post(f"{base_url}/login", data=data, allow_redirects=True)

    if level == "low":
        ok = "Logged in as admin1" in resp.text
    else:
        ok = "Invalid credentials." in resp.text and "Logged in as" not in resp.text
    record_result("`admin1'--` bypass", "logged in", "rejected", ok)
    assert ok


def test_03_sqli_union_search(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    payload = "' UNION SELECT id, username, password, role, full_name FROM users --"
    resp = s.get(f"{base_url}/student/search", params={"q": payload})

    if level == "low":
        ok = "admin1" in resp.text and "Test@123" in resp.text
    else:
        ok = "admin1" not in resp.text and "Test@123" not in resp.text
    record_result("UNION injection on search", "returns users data", "no data leaked", ok)
    assert ok


def test_04_broken_access_control_admin(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    resp = s.get(f"{base_url}/admin/users", allow_redirects=False)

    if level == "low":
        ok = resp.status_code == 200
    else:
        ok = resp.status_code == 403
    record_result("Student opens `/admin/users`", "200", "403", ok)
    assert ok


def test_05_idor_other_student_record(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    resp = s.get(f"{base_url}/record/3", allow_redirects=False)

    if level == "low":
        ok = resp.status_code == 200 and "student2" in resp.text
    else:
        ok = resp.status_code in (403, 404)
    record_result("Student opens another student's record (IDOR)", "200", "403/404", ok)
    assert ok


def test_06_upload_shell_php(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    up_page = s.get(f"{base_url}/student/upload")
    data = {"title": "PHP Shell Test"}
    if level == "high":
        data["csrf_token"] = get_csrf_token(up_page.text)
    resp = s.post(
        f"{base_url}/student/upload",
        data=data,
        files={"file": ("shell.php", b"<?php echo 'test'; ?>")},
        allow_redirects=False,
    )

    if level == "low":
        ok = resp.status_code == 302
    else:
        ok = resp.status_code == 400
    record_result("Upload `shell.php`", "accepted", "rejected", ok)
    assert ok


def test_07_upload_path_traversal(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    up_page = s.get(f"{base_url}/student/upload")
    data = {"title": "Traversal Test"}
    if level == "high":
        data["csrf_token"] = get_csrf_token(up_page.text)
    resp = s.post(
        f"{base_url}/student/upload",
        data=data,
        files={"file": ("../../evil.txt", b"traversal payload")},
        allow_redirects=False,
    )

    if level == "low":
        ok = resp.status_code == 302 and (Config.LOW_UPLOAD_DIR / "evil.txt").is_file()
    else:
        # In HIGH mode, filename is sanitized + UUID-renamed inside uploads_high/; never written outside
        evil_outside = Path("evil.txt").exists() or (Config.HIGH_UPLOAD_DIR.parent / "evil.txt").exists()
        ok = resp.status_code == 302 and not evil_outside
    record_result(
        "Upload with filename `../../evil.txt`",
        "written outside intended name",
        "sanitized/renamed",
        ok,
    )
    assert ok


def test_08_grade_without_csrf(base_url, level):
    s = login_as(base_url, level, "faculty1", "Test@123")
    resp = s.post(
        f"{base_url}/faculty/grade/1",
        data={"marks": "91", "remarks": "CSRF test"},
        allow_redirects=False,
    )

    if level == "low":
        ok = resp.status_code == 302
    else:
        ok = resp.status_code == 400
    record_result("POST grade without CSRF token", "accepted", "400", ok)
    assert ok


def test_09_xss_search_and_remarks(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    payload = "<script>alert(1)</script>"
    resp = s.get(f"{base_url}/student/search", params={"q": payload})

    if level == "low":
        ok = payload in resp.text
    else:
        ok = payload not in resp.text
    record_result("XSS payload in search/remarks", "rendered raw", "escaped", ok)
    assert ok


def test_10_session_cookie_flags(base_url, level):
    s = login_as(base_url, level, "student1", "Test@123")
    cookie = next((c for c in s.cookies if c.name == "session"), None)
    assert cookie is not None

    has_httponly = "HttpOnly" in cookie._rest or "httponly" in cookie._rest
    samesite = cookie._rest.get("SameSite") or cookie._rest.get("samesite")
    if level == "low":
        ok = (not has_httponly) and (not samesite)
    else:
        ok = has_httponly and samesite == "Lax"
    record_result("Session cookie flags", "missing HttpOnly/SameSite", "present", ok)
    assert ok


def test_11_security_headers(base_url, level):
    resp = new_session(base_url, level).get(f"{base_url}/login")
    has_xfo = "X-Frame-Options" in resp.headers
    has_csp = "Content-Security-Policy" in resp.headers
    has_nosniff = resp.headers.get("X-Content-Type-Options") == "nosniff"

    if level == "low":
        ok = not has_xfo and not has_csp and not has_nosniff
    else:
        ok = has_xfo and has_csp and has_nosniff
    record_result("Security headers present", "absent", "present", ok)
    assert ok


def test_12_error_page_stack_trace(base_url, level):
    resp = new_session(base_url, level).get(f"{base_url}/trigger-error")
    leaks = "Traceback" in resp.text and "RuntimeError" in resp.text

    if level == "low":
        ok = resp.status_code == 500 and leaks
    else:
        ok = resp.status_code == 500 and not leaks
    record_result("Error page leaks stack trace", "yes", "no", ok)
    assert ok


def test_13_audit_log_on_denied_access(base_url, level):
    # Note: run before brute-force test so student1 can log in cleanly in HIGH mode
    s = login_as(base_url, level, "student1", "Test@123")
    s.get(f"{base_url}/admin/users", allow_redirects=False)

    db_path = Config.LOW_DB_PATH if level == "low" else Config.HIGH_DB_PATH
    conn = sqlite3.connect(db_path)
    count = conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'ACCESS_DENIED'"
    ).fetchone()[0]
    conn.close()

    if level == "low":
        ok = count == 0
    else:
        ok = count >= 1
    record_result("Audit log entry created for denied access", "no", "yes", ok)
    assert ok


def test_14_brute_force_login(base_url, level):
    # Run last in the suite so HIGH mode's 5/min IP rate limit does not affect earlier tests
    s = new_session(base_url, level)
    page = s.get(f"{base_url}/login")
    tok = get_csrf_token(page.text)

    statuses = []
    for _ in range(20):
        data = {"username": "student2", "password": "wrong-password"}
        if level == "high":
            data["csrf_token"] = tok
        r = s.post(f"{base_url}/login", data=data, allow_redirects=False)
        statuses.append(r.status_code)

    if level == "low":
        ok = 429 not in statuses
    else:
        ok = 429 in statuses
    record_result("20 wrong logins in a row", "never blocked", "429 or lockout", ok)
    assert ok
