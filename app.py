"""Flask application factory and routes for SecureLab Records."""

import logging
import sqlite3
import traceback
from datetime import datetime, timezone

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException

from config import Config
from db import close_db, get_db
from security import (
    check_ownership,
    get_upload_path,
    hash_password,
    is_account_locked,
    is_low_allowed,
    record_failed_login,
    reset_failed_logins,
    role_required,
    run_search,
    save_upload,
    security_level,
    validate_password_policy,
    validate_username,
    verify_password,
    verify_record_integrity,
    write_audit_log,
)

csrf = CSRFProtect()
login_manager = LoginManager()
_server_logger = logging.getLogger("securelab.server")


class User(UserMixin):
    """Authenticated user wrapper for Flask-Login."""

    def __init__(self, row: sqlite3.Row):
        self.id = row["id"]
        self.username = row["username"]
        self.role = row["role"]
        self.full_name = row["full_name"]
        self.active = bool(row["active"])
        self.must_change_password = bool(row["must_change_password"])

    @property
    def is_active(self) -> bool:
        return self.active


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    """Reload user from the active security-level database."""
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ? AND active = 1", (uid,)).fetchone()
    return User(row) if row else None


def create_app() -> Flask:
    """Create and configure the SecureLab Records Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # Check CSRF manually in before_request so it can be toggled per security level
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False

    # Ensure runtime directories exist
    Config.LOW_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    Config.HIGH_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    Config.LOG_DIR.mkdir(parents=True, exist_ok=True)

    # Never enable Flask debug mode in HIGH mode
    app.debug = False

    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "login"
    limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")
    limiter.init_app(app)

    # Close SQLite connections after each request
    app.teardown_appcontext(close_db)

    @app.before_request
    def apply_level_controls():
        """Apply level-dependent session, cookie, upload-size, CSRF, and password-change controls."""
        level = security_level()
        if level == "high":
            # FIX (HIGH MODE): Hardened session cookie flags, 30-min lifetime, 2 MB upload cap
            session.permanent = True
            current_app.config["SESSION_COOKIE_HTTPONLY"] = True
            current_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
            current_app.config["SESSION_COOKIE_SECURE"] = Config.SESSION_COOKIE_SECURE
            current_app.config["MAX_CONTENT_LENGTH"] = Config.MAX_UPLOAD_BYTES

            # FIX (HIGH MODE): Enforce Flask-WTF CSRF protection on state-changing requests
            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                csrf.protect()

            # FIX (HIGH MODE): Force password change on first login for newly created users
            allowed_endpoints = {"change_password", "logout", "set_level", "static"}
            if (
                current_user.is_authenticated
                and current_user.must_change_password
                and request.endpoint not in allowed_endpoints
            ):
                return redirect(url_for("change_password"))
        else:
            # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Weak session & no upload size limit
            session.permanent = False
            current_app.config["SESSION_COOKIE_HTTPONLY"] = False
            current_app.config["SESSION_COOKIE_SAMESITE"] = None
            current_app.config["SESSION_COOKIE_SECURE"] = False
            current_app.config["MAX_CONTENT_LENGTH"] = None
            # INTENTIONAL VULNERABILITY (LOW MODE ONLY): No CSRF protection

    @app.after_request
    def apply_security_headers(response):
        """Attach security headers in HIGH mode; omit them in LOW mode."""
        if security_level() == "high":
            # FIX (HIGH MODE): Security headers to prevent MIME sniffing, clickjacking, and XSS
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
            )
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            if current_user.is_authenticated:
                response.headers["Cache-Control"] = "no-store"
        else:
            # INTENTIONAL VULNERABILITY (LOW MODE ONLY): No security headers set
            pass
        return response

    @app.context_processor
    def inject_security_context():
        """Make active security level and LOW availability visible to all templates."""
        return {
            "security_level": security_level(),
            "allow_low_security": is_low_allowed(),
        }

    # -------------------- ERROR HANDLERS --------------------

    @app.errorhandler(403)
    def forbidden_error(error):
        if security_level() == "high":
            write_audit_log(
                get_db("high"),
                "ACCESS_DENIED",
                detail=f"403 on {request.method} {request.path}",
            )
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found_error(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(Exception)
    def unhandled_exception(error):
        if isinstance(error, HTTPException):
            return error
        tb = traceback.format_exc()
        if security_level() == "low":
            # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Verbose errors - stack trace leaked to user
            return f"<h1>500 Internal Server Error (LOW MODE)</h1><pre>{tb}</pre>", 500
        # FIX (HIGH MODE): Log details server-side only; show generic 500 page
        _server_logger.error("Unhandled exception on %s:\n%s", request.path, tb)
        return render_template("errors/500.html"), 500

    @app.route("/trigger-error")
    def trigger_error():
        """Route to demonstrate verbose stack trace (LOW) vs custom 500 page (HIGH)."""
        raise RuntimeError("Simulated internal server error for security testing.")

    # -------------------- MODE SELECTION & AUTH --------------------

    @app.route("/")
    def index():
        """Mode-selection start page."""
        return render_template("index.html")

    @app.route("/set-level/<level>", methods=["POST", "GET"])
    def set_level(level: str):
        """Switch between LOW and HIGH security modes and log out the current user."""
        prev_user = current_user.username if current_user.is_authenticated else "anonymous"
        prev_uid = current_user.id if current_user.is_authenticated else None
        if current_user.is_authenticated:
            logout_user()
        session.clear()

        requested = level.lower()
        if requested == "low" and is_low_allowed():
            session["level"] = "low"
            write_audit_log(
                get_db("high"),
                "LEVEL_SWITCH",
                detail="Switched to LOW mode",
                user_id=prev_uid,
                username=prev_user,
                force_high=True,
            )
            flash("Switched to Security: LOW (vulnerable, local only). Session cleared.", "warning")
        else:
            # FIX (HIGH MODE): Ignore any attempt to enable LOW mode when ALLOW_LOW_SECURITY is not true
            session["level"] = "high"
            write_audit_log(
                get_db("high"),
                "LEVEL_SWITCH",
                detail="Switched to HIGH mode",
                user_id=prev_uid,
                username=prev_user,
                force_high=True,
            )
            flash("Switched to Security: HIGH (hardened). Session cleared.", "success")

        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit(
        "5 per minute",
        methods=["POST"],
        exempt_when=lambda: security_level() == "low",
    )
    def login():
        """Authenticate users in LOW (SQLi/plain-text) or HIGH (parameterized/bcrypt/lockout) mode."""
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            level = security_level()
            db = get_db(level)

            if level == "low":
                # INTENTIONAL VULNERABILITY (LOW MODE ONLY): SQL Injection in login - query built by string concatenation
                query = (
                    f"SELECT * FROM users WHERE username = '{username}' "
                    f"AND password = '{password}' AND active = 1"
                )
                try:
                    row = db.execute(query).fetchone()
                except sqlite3.Error as exc:
                    # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Verbose error - raw SQL error shown
                    flash(f"SQL Error: {exc} | Query: {query}", "error")
                    return render_template("login.html")

                if row:
                    user = User(row)
                    login_user(user)
                    flash(f"Logged in as {user.username} ({user.role}).", "success")
                    return redirect(url_for("dashboard"))

                flash("Invalid username or password.", "error")
                return render_template("login.html")

            # --- HIGH MODE ---
            if not validate_username(username) or not password:
                write_audit_log(db, "LOGIN_FAIL", detail="Invalid username format or empty password", username=username[:32])
                flash("Invalid credentials.", "error")
                return render_template("login.html")

            row = db.execute(
                "SELECT * FROM users WHERE username = ? AND active = 1",
                (username,),
            ).fetchone()

            if not row:
                write_audit_log(db, "LOGIN_FAIL", detail="Unknown or inactive user", username=username)
                flash("Invalid credentials.", "error")
                return render_template("login.html")

            if is_account_locked(row):
                write_audit_log(db, "LOGIN_FAIL", detail="Attempt while account locked", user_id=row["id"], username=username)
                flash("Invalid credentials.", "error")
                return render_template("login.html")

            if verify_password(password, row["password"]):
                reset_failed_logins(db, row["id"])
                user = User(row)
                login_user(user)
                write_audit_log(db, "LOGIN_SUCCESS", detail=f"role={user.role}", user_id=user.id, username=user.username)
                flash(f"Logged in as {user.username} ({user.role}).", "success")
                if user.must_change_password:
                    return redirect(url_for("change_password"))
                return redirect(url_for("dashboard"))

            record_failed_login(db, row)
            updated = db.execute("SELECT failed_attempts, locked_until FROM users WHERE id = ?", (row["id"],)).fetchone()
            if updated and updated["locked_until"]:
                write_audit_log(db, "ACCOUNT_LOCKOUT", detail="5 failed attempts reached", user_id=row["id"], username=username)
            else:
                write_audit_log(db, "LOGIN_FAIL", detail="Wrong password", user_id=row["id"], username=username)
            flash("Invalid credentials.", "error")

        return render_template("login.html")

    @app.route("/logout", methods=["POST", "GET"])
    def logout():
        """Log out the current user while preserving the active security level."""
        level = security_level()
        if current_user.is_authenticated:
            if level == "high":
                write_audit_log(get_db("high"), "LOGOUT", detail="User logged out")
            logout_user()
        session.clear()
        if level == "low" and is_low_allowed():
            session["level"] = "low"
        else:
            session["level"] = "high"
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required
    def change_password():
        """Allow (or force on first login in HIGH mode) a user to change their password."""
        if request.method == "POST":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")

            db = get_db()
            row = db.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()
            if not row or not verify_password(current_pw, row["password"]):
                flash("Current password is incorrect.", "error")
                return render_template("change_password.html"), 400

            if new_pw != confirm_pw:
                flash("New passwords do not match.", "error")
                return render_template("change_password.html"), 400

            if security_level() == "high":
                ok, err = validate_password_policy(new_pw)
                if not ok:
                    flash(err, "error")
                    return render_template("change_password.html"), 400

            new_stored = hash_password(new_pw)
            db.execute(
                "UPDATE users SET password = ?, must_change_password = 0 WHERE id = ?",
                (new_stored, current_user.id),
            )
            db.commit()
            write_audit_log(db, "PASSWORD_CHANGE", detail="User updated password")
            flash("Password updated successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("change_password.html")

    @app.route("/dashboard")
    @login_required
    def dashboard():
        """Redirect authenticated user to their role-specific dashboard."""
        if current_user.role == "admin":
            return redirect(url_for("admin_dashboard"))
        if current_user.role == "faculty":
            return redirect(url_for("faculty_dashboard"))
        return redirect(url_for("student_dashboard"))

    # -------------------- PHASE 3: STUDENT ROUTES --------------------

    @app.route("/student")
    @login_required
    @role_required("student")
    def student_dashboard():
        """Student dashboard showing the student's own lab records."""
        db = get_db()
        records = db.execute(
            """
            SELECT r.*, g.username AS graded_by_username
            FROM records r
            LEFT JOIN users g ON r.graded_by = g.id
            WHERE r.student_id = ?
            ORDER BY r.id DESC
            """,
            (current_user.id,),
        ).fetchall()
        return render_template("student_dashboard.html", records=records)

    @app.route("/student/upload", methods=["GET", "POST"])
    @login_required
    @role_required("student")
    def student_upload():
        """Upload a new lab record (unrestricted in LOW, validated in HIGH)."""
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            file_obj = request.files.get("file")

            if not title:
                flash("Record title is required.", "error")
                return render_template("upload.html")

            if not file_obj or not file_obj.filename:
                flash("Please select a file to upload.", "error")
                return render_template("upload.html")

            try:
                stored_name, original_name, sha256_hex = save_upload(file_obj)
            except ValueError as exc:
                flash(str(exc), "error")
                return render_template("upload.html"), 400

            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            db = get_db()
            db.execute(
                """
                INSERT INTO records (student_id, title, filename, original_name, uploaded_at, sha256)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (current_user.id, title, stored_name, original_name, now_iso, sha256_hex),
            )
            db.commit()
            write_audit_log(db, "UPLOAD", detail=f"title={title}, file={original_name}")
            flash("Lab record uploaded successfully.", "success")
            return redirect(url_for("student_dashboard"))

        return render_template("upload.html")

    @app.route("/student/search")
    @login_required
    @role_required("student")
    def student_search():
        """Search own lab records (SQLi + reflected XSS in LOW; parameterized + escaped in HIGH)."""
        query_text = request.args.get("q", "")
        results = []
        sql_error = None

        if query_text != "":
            db = get_db()
            try:
                results = run_search(db, current_user.id, query_text)
            except sqlite3.Error as exc:
                # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Verbose error - raw SQL error shown
                sql_error = str(exc)
            except ValueError as exc:
                flash(str(exc), "error")

        return render_template(
            "search.html",
            query_text=query_text,
            results=results,
            sql_error=sql_error,
        )

    @app.route("/record/<int:record_id>")
    @login_required
    def view_record(record_id: int):
        """View a single lab record (IDOR in LOW mode; ownership-checked in HIGH mode)."""
        db = get_db()
        record = check_ownership(db, record_id, current_user)
        if not record:
            abort(404 if security_level() == "low" else 403)

        integrity_status = verify_record_integrity(record)
        preview_text = None
        file_path = get_upload_path(record["filename"])
        if file_path.is_file() and record["original_name"].lower().endswith(".txt"):
            try:
                preview_text = file_path.read_text(encoding="utf-8", errors="replace")[:4000]
            except OSError:
                preview_text = None

        return render_template(
            "record_view.html",
            record=record,
            integrity_status=integrity_status,
            preview_text=preview_text,
        )

    @app.route("/record/<int:record_id>/download")
    @login_required
    def download_record(record_id: int):
        """Download an uploaded record file (IDOR in LOW; ownership-checked in HIGH)."""
        db = get_db()
        record = check_ownership(db, record_id, current_user)
        if not record:
            abort(403)

        file_path = get_upload_path(record["filename"])
        if not file_path.is_file():
            abort(404)

        return send_file(
            file_path,
            as_attachment=True,
            download_name=record["original_name"],
        )

    @app.route("/uploads_low/<path:filename>")
    def serve_low_upload(filename: str):
        """Web-accessible uploads folder in LOW mode only (disabled in HIGH mode)."""
        if security_level() != "low":
            abort(404)
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Uploads stored in web-accessible folder
        return send_from_directory(Config.LOW_UPLOAD_DIR, filename, as_attachment=False)

    # -------------------- PHASE 4 & 5: FACULTY & ADMIN ROUTES --------------------

    @app.route("/faculty")
    @login_required
    @role_required("faculty")
    def faculty_dashboard():
        """Faculty dashboard showing assigned students' records (all records in LOW mode)."""
        db = get_db()
        if security_level() == "low":
            # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Broken Access Control - no assignment/role scoping
            records = db.execute(
                """
                SELECT r.*, u.username AS student_username, u.full_name AS student_name
                FROM records r
                JOIN users u ON r.student_id = u.id
                ORDER BY r.id DESC
                """
            ).fetchall()
        else:
            # FIX (HIGH MODE): Only records of students assigned to this faculty member
            records = db.execute(
                """
                SELECT r.*, u.username AS student_username, u.full_name AS student_name
                FROM records r
                JOIN users u ON r.student_id = u.id
                JOIN assignments a ON a.student_id = r.student_id
                WHERE a.faculty_id = ?
                ORDER BY r.id DESC
                """,
                (current_user.id,),
            ).fetchall()
        return render_template("faculty_dashboard.html", records=records)

    @app.route("/faculty/grade/<int:record_id>", methods=["GET", "POST"])
    @login_required
    @role_required("faculty")
    def faculty_grade(record_id: int):
        """Grade a student's lab record (0-100) and add remarks."""
        db = get_db()
        record = check_ownership(db, record_id, current_user)
        if not record:
            abort(403)

        if request.method == "POST":
            marks_raw = request.form.get("marks", "").strip()
            remarks = request.form.get("remarks", "").strip()

            try:
                marks = int(marks_raw)
                if not (0 <= marks <= 100):
                    raise ValueError
            except ValueError:
                flash("Marks must be an integer between 0 and 100.", "error")
                return render_template("grade_record.html", record=record), 400

            db.execute(
                "UPDATE records SET marks = ?, remarks = ?, graded_by = ? WHERE id = ?",
                (marks, remarks, current_user.id, record_id),
            )
            db.commit()
            write_audit_log(db, "GRADE_CHANGE", detail=f"record_id={record_id}, marks={marks}")
            flash("Grade saved.", "success")
            return redirect(url_for("faculty_dashboard"))

        return render_template("grade_record.html", record=record)

    @app.route("/admin")
    @login_required
    @role_required("admin")
    def admin_dashboard():
        """Admin dashboard showing all records across all students."""
        db = get_db()
        records = db.execute(
            """
            SELECT r.*, u.username AS student_username, u.full_name AS student_name
            FROM records r
            JOIN users u ON r.student_id = u.id
            ORDER BY r.id DESC
            """
        ).fetchall()
        return render_template("admin_dashboard.html", records=records)

    @app.route("/admin/users", methods=["GET", "POST"])
    @login_required
    @role_required("admin")
    def admin_users():
        """List users and create new users (no role/CSRF/policy check in LOW mode)."""
        db = get_db()
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            full_name = request.form.get("full_name", "").strip()
            role = request.form.get("role", "").strip()
            password = request.form.get("password", "")

            if security_level() == "high":
                if not validate_username(username):
                    flash("Username must be 3-32 characters (letters, numbers, _, ., -).", "error")
                    return redirect(url_for("admin_users"))
                ok, err = validate_password_policy(password)
                if not ok:
                    flash(err, "error")
                    return redirect(url_for("admin_users"))

            if role not in ("student", "faculty", "admin") or not username or not full_name or not password:
                flash("All user fields are required.", "error")
                return redirect(url_for("admin_users"))

            stored_pw = hash_password(password)
            must_change = 1 if security_level() == "high" else 0
            try:
                db.execute(
                    """
                    INSERT INTO users (username, password, role, full_name, active, must_change_password)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (username, stored_pw, role, full_name, must_change),
                )
                db.commit()
                write_audit_log(db, "USER_CREATE", detail=f"created={username}, role={role}")
                flash(f"User '{username}' created.", "success")
            except sqlite3.IntegrityError:
                flash(f"Username '{username}' already exists.", "error")
            return redirect(url_for("admin_users"))

        users = db.execute(
            "SELECT id, username, full_name, role, active, failed_attempts, locked_until FROM users ORDER BY id ASC"
        ).fetchall()
        return render_template("admin_users.html", users=users)

    @app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
    @login_required
    @role_required("admin")
    def admin_toggle_user(user_id: int):
        """Enable or disable a user account."""
        if user_id == current_user.id:
            flash("You cannot disable your own account.", "error")
            return redirect(url_for("admin_users"))

        db = get_db()
        row = db.execute("SELECT id, active, username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            abort(404)
        new_active = 0 if row["active"] else 1
        db.execute("UPDATE users SET active = ? WHERE id = ?", (new_active, user_id))
        db.commit()
        state = "enabled" if new_active else "disabled"
        write_audit_log(db, "USER_TOGGLE", detail=f"target={row['username']}, state={state}")
        flash(f"User '{row['username']}' {state}.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/assignments", methods=["GET", "POST"])
    @login_required
    @role_required("admin")
    def admin_assignments():
        """Manage faculty-to-student assignments."""
        db = get_db()
        if request.method == "POST":
            try:
                faculty_id = int(request.form.get("faculty_id", ""))
                student_id = int(request.form.get("student_id", ""))
            except ValueError:
                flash("Invalid faculty or student selection.", "error")
                return redirect(url_for("admin_assignments"))

            try:
                db.execute(
                    "INSERT INTO assignments (faculty_id, student_id) VALUES (?, ?)",
                    (faculty_id, student_id),
                )
                db.commit()
                flash("Assignment added.", "success")
            except sqlite3.IntegrityError:
                flash("This student is already assigned to that faculty member.", "error")
            return redirect(url_for("admin_assignments"))

        faculty_list = db.execute(
            "SELECT id, username, full_name FROM users WHERE role = 'faculty' AND active = 1 ORDER BY username"
        ).fetchall()
        student_list = db.execute(
            "SELECT id, username, full_name FROM users WHERE role = 'student' AND active = 1 ORDER BY username"
        ).fetchall()
        assignments = db.execute(
            """
            SELECT a.id,
                   f.username AS faculty_username, f.full_name AS faculty_name,
                   s.username AS student_username, s.full_name AS student_name
            FROM assignments a
            JOIN users f ON a.faculty_id = f.id
            JOIN users s ON a.student_id = s.id
            ORDER BY f.username, s.username
            """
        ).fetchall()
        return render_template(
            "admin_assignments.html",
            faculty_list=faculty_list,
            student_list=student_list,
            assignments=assignments,
        )

    @app.route("/admin/assignments/<int:assignment_id>/delete", methods=["POST"])
    @login_required
    @role_required("admin")
    def admin_delete_assignment(assignment_id: int):
        """Remove a faculty-student assignment."""
        db = get_db()
        db.execute("DELETE FROM assignments WHERE id = ?", (assignment_id,))
        db.commit()
        flash("Assignment removed.", "success")
        return redirect(url_for("admin_assignments"))

    @app.route("/admin/audit")
    @login_required
    @role_required("admin")
    def admin_audit():
        """Admin audit log viewer with filters (HIGH mode)."""
        if security_level() == "low":
            flash("Audit logging is disabled in LOW mode.", "warning")
            return redirect(url_for("admin_dashboard"))

        db = get_db("high")
        action_filter = request.args.get("action", "").strip()
        user_filter = request.args.get("username", "").strip()
        date_filter = request.args.get("date", "").strip()

        conditions = []
        params = []
        if action_filter:
            conditions.append("action = ?")
            params.append(action_filter)
        if user_filter:
            conditions.append("username LIKE ?")
            params.append(f"%{user_filter}%")
        if date_filter:
            conditions.append("timestamp LIKE ?")
            params.append(f"{date_filter}%")

        where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        logs = db.execute(
            f"SELECT * FROM audit_log {where_sql} ORDER BY id DESC LIMIT 200",
            params,
        ).fetchall()

        denied_count = db.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'ACCESS_DENIED'"
        ).fetchone()[0]
        failed_login_count = db.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'LOGIN_FAIL'"
        ).fetchone()[0]
        action_rows = db.execute(
            "SELECT DISTINCT action FROM audit_log ORDER BY action"
        ).fetchall()
        action_types = [r["action"] for r in action_rows]

        return render_template(
            "admin_audit.html",
            logs=logs,
            denied_count=denied_count,
            failed_login_count=failed_login_count,
            action_types=action_types,
            selected_action=action_filter,
            selected_username=user_filter,
            selected_date=date_filter,
        )

    return app


app = create_app()

if __name__ == "__main__":
    # Never run with debug=True unless explicitly in local LOW-allowed development
    app.run(host="127.0.0.1", port=5000, debug=False)
