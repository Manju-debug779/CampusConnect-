import os
import secrets
import sqlite3
import time
import uuid
from functools import wraps
from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
import requests
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "hub.db")
DEFAULT_UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

ALLOWED_EXTENSIONS = {
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "doc",
    "docx",
    "ppt",
    "pptx",
    "txt",
}

DEFAULT_COURSES = [
    ("BCA", "Bachelor of Computer Applications", 6),
    ("BSC", "Bachelor of Science", 6),
    ("BCOM", "Bachelor of Commerce", 6),
]

DEFAULT_SUBJECTS = [
    ("BCA", "Operating Systems", "BCA501", "Sem 5"),
    ("BCA", "Computer Networks", "BCA502", "Sem 5"),
    ("BCA", "Database Management Systems", "BCA503", "Sem 5"),
    ("BCA", "Python Programming", "BCA504", "Sem 5"),
    ("BCA", "Data Structures", "BCA505", "Sem 5"),
]

DEFAULT_INSTITUTIONAL_USERS = [
    ("Dr. S. Kulkarni", "principal@campus.edu", "Principal@123", "principal"),
    ("Prof. Anand Shetty", "hod@campus.edu", "Hod@12345", "hod"),
    ("Prof. Kavita Rao", "staff@campus.edu", "Staff@123", "staff"),
]

STAFF_ROLES = {"staff", "hod", "principal"}
INSTITUTIONAL_ROLES = {"staff", "hod", "principal", "admin"}
SEMESTER_OPTIONS = ["Sem 1", "Sem 2", "Sem 3", "Sem 4", "Sem 5", "Sem 6"]
FEE_CATEGORIES = ["University Fees", "Exam Fees", "Event Fees"]

OTP_TTL_SECONDS = 600
BREVO_SEND_EMAIL_URL = "https://api.brevo.com/v3/smtp/email"

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "FLASK_SECRET_KEY", "dev-secret-key-change-in-production"
)
app.config["DATABASE_PATH"] = os.environ.get("DATABASE_PATH", DEFAULT_DB_PATH)
app.config["UPLOAD_FOLDER"] = os.environ.get(
    "UPLOAD_FOLDER", DEFAULT_UPLOAD_FOLDER
)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
app.config["SESSION_PERMANENT"] = False


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db_path = app.config["DATABASE_PATH"]
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(error=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db_path = app.config["DATABASE_PATH"]
    upload_folder = app.config["UPLOAD_FOLDER"]
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    os.makedirs(upload_folder, exist_ok=True)

    schema_path = os.path.join(BASE_DIR, "schema.sql")
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        with open(schema_path, "r", encoding="utf-8") as f:
            conn.executescript(f.read())

        user_cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "is_suspended" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN is_suspended INTEGER NOT NULL DEFAULT 0")
        if "suspended_until" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN suspended_until INTEGER")

        pay_cols = [r[1] for r in conn.execute("PRAGMA table_info(fee_payments)").fetchall()]
        if "receipt_no" not in pay_cols:
            conn.execute("ALTER TABLE fee_payments ADD COLUMN receipt_no TEXT")

        fee_cols = [r[1] for r in conn.execute("PRAGMA table_info(fee_items)").fetchall()]
        if "admin_email" not in fee_cols:
            conn.execute("ALTER TABLE fee_items ADD COLUMN admin_email TEXT")

        course_count = conn.execute("SELECT COUNT(*) FROM courses").fetchone()[0]
        if course_count == 0:
            conn.executemany(
                "INSERT INTO courses (code, name, total_semesters) VALUES (?, ?, ?)",
                DEFAULT_COURSES,
            )

        subj_count = conn.execute("SELECT COUNT(*) FROM subjects").fetchone()[0]
        if subj_count == 0:
            for course_code, subj_name, subj_code, sem in DEFAULT_SUBJECTS:
                row = conn.execute(
                    "SELECT id FROM courses WHERE code = ?", (course_code,)
                ).fetchone()
                if row:
                    conn.execute(
                        "INSERT INTO subjects (course_id, name, code, semester) VALUES (?, ?, ?, ?)",
                        (row[0], subj_name, subj_code, sem),
                    )

        staff_count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role IN ('staff', 'hod', 'principal')"
        ).fetchone()[0]
        if staff_count == 0:
            for name, email, raw_pw, role in DEFAULT_INSTITUTIONAL_USERS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO users (name, email, password_hash, role, is_verified)
                    VALUES (?, ?, ?, ?, 1)
                    """,
                    (name, email.lower(), generate_password_hash(raw_pw), role),
                )

        conn.commit()


def current_role() -> str | None:
    if session.get("is_admin") or session.get("user_role") == "admin":
        return "admin"
    return session.get("user_role")


def is_authenticated() -> bool:
    return current_role() is not None


def is_admin_logged_in() -> bool:
    return current_role() == "admin"


def is_institutional_user() -> bool:
    return current_role() in INSTITUTIONAL_ROLES


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not is_authenticated():
            flash("Please sign in to access your portal.", "error")
            return redirect(url_for("student_login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped_view


def admin_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not is_admin_logged_in():
            flash("Please log in as an administrator to perform this action.", "error")
            return redirect(url_for("admin_login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped_view


def institutional_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not is_institutional_user():
            flash(
                "Please log in as Staff, HOD, Principal, or Admin to perform this action.",
                "error",
            )
            return redirect(url_for("institutional_login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped_view


def allowed_file(filename: str) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def generate_otp(ttl_seconds: int = OTP_TTL_SECONDS) -> tuple[str, int]:
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = int(time.time()) + ttl_seconds
    return code, expires_at


def send_otp_email(to_email: str, name: str, otp_code: str) -> None:
    api_key = os.environ.get("BREVO_API_KEY", "").strip()
    sender_email = (
        os.environ.get("MAIL_SENDER_EMAIL")
        or os.environ.get("MAIL_USERNAME")
        or "manjunatha65564@gmail.com"
    ).strip()
    sender_name = os.environ.get("MAIL_SENDER_NAME", "CampusConnect").strip()

    if not api_key:
        raise RuntimeError("BREVO_API_KEY must be configured in environment variables.")
    if not sender_email:
        raise RuntimeError(
            "MAIL_SENDER_EMAIL or MAIL_USERNAME must be configured in environment variables."
        )

    headers = {
        "accept": "application/json",
        "api-key": api_key,
        "content-type": "application/json",
    }
    payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": to_email, "name": name}],
        "subject": "Your Verification Code — CampusConnect",
        "textContent": (
            f"Hi {name},\n\n"
            f"Your 6-digit verification code is: {otp_code}\n"
            f"This code expires in 10 minutes.\n"
        ),
        "htmlContent": (
            f"<p>Hi {name},</p>"
            f"<p>Your 6-digit verification code is: <strong>{otp_code}</strong></p>"
            f"<p>This code expires in 10 minutes.</p>"
        ),
    }

    try:
        response = requests.post(
            BREVO_SEND_EMAIL_URL,
            json=payload,
            headers=headers,
            timeout=15,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Failed to reach Brevo email API: {exc}") from exc

    if response.status_code not in (200, 201, 202):
        raise RuntimeError(f"Brevo API error ({response.status_code}): {response.text}")


def _pdf_escape(text: str) -> str:
    return (
        (text or "")
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def build_receipt_pdf_bytes(lines: list[str]) -> bytes:
    content_ops = ["BT", "/F1 12 Tf", "50 740 Td", "18 TL"]
    for idx, line in enumerate(lines):
        if idx == 0:
            content_ops.append(f"/F1 15 Tf ({_pdf_escape(line)}) Tj /F1 11 Tf T*")
        else:
            content_ops.append(f"({_pdf_escape(line)}) Tj T*")
    content_ops.append("ET")
    stream_data = "\n".join(content_ops).encode("latin-1", errors="replace")

    obj1 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    obj2 = b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    obj3 = (
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
    )
    obj4 = b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    obj5 = (
        f"5 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
        + stream_data
        + b"\nendstream\nendobj\n"
    )

    body = obj1 + obj2 + obj3 + obj4 + obj5
    header = b"%PDF-1.4\n"
    offsets = []
    pos = len(header)
    for obj in (obj1, obj2, obj3, obj4, obj5):
        offsets.append(pos)
        pos += len(obj)

    xref_pos = pos
    xref = [f"xref\n0 {len(offsets) + 1}\n0000000000 65535 f \n".encode("ascii")]
    for off in offsets:
        xref.append(f"{off:010d} 00000 n \n".encode("ascii"))

    trailer = (
        f"trailer\n<< /Size {len(offsets) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return header + body + b"".join(xref) + trailer


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(error):
    flash("File is too large. Maximum allowed size is 25 MB.", "error")
    return redirect(request.referrer or url_for("index"))


@app.context_processor
def inject_globals():
    return {
        "is_authenticated": is_authenticated(),
        "is_admin": is_admin_logged_in(),
        "is_institutional": is_institutional_user(),
        "current_role": current_role(),
        "current_user_name": session.get("user_name"),
        "current_user_email": session.get("user_email"),
        "current_course_code": session.get("course_code"),
        "current_semester": session.get("semester"),
        "semester_options": SEMESTER_OPTIONS,
        "fee_categories": FEE_CATEGORIES,
    }


@app.route("/api/institutional-accounts")
def api_institutional_accounts():
    role = (request.args.get("role") or "").strip().lower()
    db = get_db()
    if role in STAFF_ROLES:
        rows = db.execute(
            """
            SELECT id, name, email, role
            FROM users
            WHERE role = ? AND is_verified = 1
            ORDER BY name ASC
            """,
            (role,),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT id, name, email, role
            FROM users
            WHERE role IN ('staff', 'hod', 'principal') AND is_verified = 1
            ORDER BY role ASC, name ASC
            """,
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/login", methods=["GET", "POST"])
def student_login():
    if is_authenticated():
        return redirect(url_for("index"))

    db = get_db()
    next_url = request.args.get("next") or request.form.get("next") or url_for("index")

    institutional_accounts = db.execute(
        """
        SELECT id, name, email, role
        FROM users
        WHERE role = 'hod' AND is_verified = 1
        ORDER BY name ASC
        """
    ).fetchall()

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        user = db.execute(
            """
            SELECT u.id, u.name, u.email, u.password_hash, u.role, u.course_id, u.semester,
                   u.is_verified, u.is_suspended, u.suspended_until, c.code AS course_code
            FROM users u
            LEFT JOIN courses c ON u.course_id = c.id
            WHERE u.email = ?
            """,
            (email,),
        ).fetchone()

        if user and user["is_suspended"] == 1:
            now = int(time.time())
            until = user["suspended_until"]
            if until and now >= int(until):
                db.execute(
                    "UPDATE users SET is_suspended = 0, suspended_until = NULL WHERE id = ?",
                    (user["id"],),
                )
                db.commit()
            else:
                if until:
                    until_str = time.strftime("%d %b %Y, %I:%M %p", time.localtime(int(until)))
                    flash(f"Your account is suspended until {until_str}.", "error")
                else:
                    flash("Your account has been permanently suspended by Admin.", "error")
                return render_template(
                    "login.html",
                    next_url=next_url,
                    institutional_accounts=institutional_accounts,
                )

        if (
            user
            and user["role"] == "student"
            and user["is_verified"] == 1
            and check_password_hash(user["password_hash"], password)
        ):
            session.clear()
            session.permanent = False
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]
            session["user_role"] = "student"
            session["course_id"] = user["course_id"]
            session["course_code"] = user["course_code"]
            session["semester"] = user["semester"]
            flash(
                f"Welcome back, {user['name']} ({user['course_code'] or ''} {user['semester'] or ''})!",
                "success",
            )
            return redirect(next_url)

        flash("Invalid student email/password or account not yet verified.", "error")

    return render_template(
        "login.html",
        next_url=next_url,
        institutional_accounts=institutional_accounts,
    )


@app.route("/signup", methods=["GET", "POST"])
@app.route("/register", methods=["GET", "POST"])
def signup():
    db = get_db()
    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        course_id_raw = (request.form.get("course_id") or "").strip()
        semester = (request.form.get("semester") or "").strip()

        if (
            not name
            or not email
            or len(password) < 6
            or not course_id_raw.isdigit()
            or semester not in SEMESTER_OPTIONS
        ):
            flash(
                "Please enter your full name, valid email, password (6+ chars), course, and semester.",
                "error",
            )
            return render_template(
                "register.html",
                courses=courses,
                name=name,
                email=email,
                selected_course_id=course_id_raw,
                selected_semester=semester,
            )

        course_id = int(course_id_raw)
        otp_code, expires_at = generate_otp()
        pw_hash = generate_password_hash(password)

        existing = db.execute(
            "SELECT id, is_verified FROM users WHERE email = ?", (email,)
        ).fetchone()

        if existing and existing["is_verified"] == 1:
            flash("An account with this email is already verified. Please sign in.", "error")
            return redirect(url_for("student_login"))

        try:
            if existing:
                db.execute(
                    """
                    UPDATE users
                    SET name = ?, password_hash = ?, course_id = ?, semester = ?, otp_code = ?, otp_expires_at = ?
                    WHERE id = ?
                    """,
                    (name, pw_hash, course_id, semester, otp_code, expires_at, existing["id"]),
                )
            else:
                db.execute(
                    """
                    INSERT INTO users (name, email, password_hash, role, course_id, semester, is_verified, otp_code, otp_expires_at)
                    VALUES (?, ?, ?, 'student', ?, ?, 0, ?, ?)
                    """,
                    (name, email, pw_hash, course_id, semester, otp_code, expires_at),
                )
            db.commit()
            send_otp_email(email, name, otp_code)
        except Exception as exc:
            flash(f"Could not send verification email: {exc}", "error")
            return render_template("register.html", courses=courses, name=name, email=email)

        session["pending_email"] = email
        flash("We sent a 6-digit verification code to your email.", "success")
        return redirect(url_for("verify_otp"))

    return render_template("register.html", courses=courses)


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    email = session.get("pending_email")
    if not email:
        flash("Please complete registration first.", "error")
        return redirect(url_for("signup"))

    if request.method == "POST":
        entered_otp = (request.form.get("otp") or "").strip()
        db = get_db()
        user = db.execute(
            """
            SELECT u.id, u.name, u.email, u.role, u.course_id, u.semester, u.otp_code, u.otp_expires_at,
                   c.code AS course_code
            FROM users u
            LEFT JOIN courses c ON u.course_id = c.id
            WHERE u.email = ?
            """,
            (email,),
        ).fetchone()

        now = int(time.time())
        if not user or not user["otp_code"] or not user["otp_expires_at"]:
            flash("No active verification code found. Request a new code.", "error")
            return render_template("verify_otp.html", email=email)

        if now > int(user["otp_expires_at"]):
            flash("Verification code has expired. Click Resend Code.", "error")
            return render_template("verify_otp.html", email=email)

        if not secrets.compare_digest(entered_otp, str(user["otp_code"])):
            flash("Invalid verification code. Please check and try again.", "error")
            return render_template("verify_otp.html", email=email)

        db.execute(
            "UPDATE users SET is_verified = 1, otp_code = NULL, otp_expires_at = NULL WHERE id = ?",
            (user["id"],),
        )
        db.commit()

        session.clear()
        session.permanent = False
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]
        session["user_role"] = user["role"]
        session["course_id"] = user["course_id"]
        session["course_code"] = user["course_code"]
        session["semester"] = user["semester"]
        flash("Email verified! Welcome to CampusConnect.", "success")
        return redirect(url_for("index"))

    return render_template("verify_otp.html", email=email)


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    email = session.get("pending_email")
    if not email:
        return redirect(url_for("signup"))

    db = get_db()
    user = db.execute(
        "SELECT id, name FROM users WHERE email = ?", (email,)
    ).fetchone()
    if not user:
        return redirect(url_for("signup"))

    otp_code, expires_at = generate_otp()
    try:
        db.execute(
            "UPDATE users SET otp_code = ?, otp_expires_at = ? WHERE id = ?",
            (otp_code, expires_at, user["id"]),
        )
        db.commit()
        send_otp_email(email, user["name"], otp_code)
        flash("A new 6-digit verification code has been sent.", "success")
    except Exception as exc:
        flash(f"Failed to resend verification code: {exc}", "error")

    return redirect(url_for("verify_otp"))


@app.route("/institutional/login", methods=["GET", "POST"])
@app.route("/staff/login", methods=["GET", "POST"])
def institutional_login():
    db = get_db()
    next_url = request.args.get("next") or request.form.get("next") or url_for("index")

    selected_role = (request.args.get("role") or request.form.get("role") or "HOD").strip()
    role_key = selected_role.lower()
    if role_key not in STAFF_ROLES:
        role_key = "hod"
        selected_role = "HOD"

    accounts = db.execute(
        """
        SELECT id, name, email, role
        FROM users
        WHERE role = ? AND is_verified = 1
        ORDER BY name ASC
        """,
        (role_key,),
    ).fetchall()

    selected_email = (
        request.form.get("account_email") or request.form.get("email") or ""
    ).strip().lower()
    action = (request.form.get("action") or "login").strip()

    if request.method == "POST":
        if action in ("send_otp", "reset_otp"):
            if not selected_email:
                flash("Please select a registered institutional email.", "error")
            else:
                user = db.execute(
                    "SELECT id, name, email, role FROM users WHERE email = ? AND role IN ('staff', 'hod', 'principal')",
                    (selected_email,),
                ).fetchone()
                if not user:
                    flash("No institutional account found with that email.", "error")
                else:
                    otp_code, expires_at = generate_otp()
                    try:
                        db.execute(
                            "UPDATE users SET otp_code = ?, otp_expires_at = ? WHERE id = ?",
                            (otp_code, expires_at, user["id"]),
                        )
                        db.commit()
                        send_otp_email(user["email"], user["name"], otp_code)
                        session["pending_email"] = user["email"]
                        flash("Verification OTP sent to your registered email.", "success")
                        return redirect(url_for("verify_otp"))
                    except Exception as exc:
                        flash(f"Could not send OTP: {exc}", "error")
        else:
            password = request.form.get("password") or ""
            user = db.execute(
                """
                SELECT id, name, email, password_hash, role, is_verified
                FROM users
                WHERE email = ?
                """,
                (selected_email,),
            ).fetchone()

            if (
                user
                and user["role"] == role_key
                and user["is_verified"] == 1
                and check_password_hash(user["password_hash"], password)
            ):
                session.clear()
                session.permanent = False
                session["user_id"] = user["id"]
                session["user_name"] = user["name"]
                session["user_email"] = user["email"]
                session["user_role"] = user["role"]
                flash(f"Signed in as {user['role'].upper()} — {user['name']}.", "success")
                return redirect(next_url)

            flash("Invalid institutional account, role, or password.", "error")

    return render_template(
        "institutional_login.html",
        next_url=next_url,
        selected_role=selected_role,
        accounts=accounts,
        selected_email=selected_email,
    )


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    next_url = request.args.get("next") or request.form.get("next") or url_for("index")
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = (request.form.get("password") or "").strip()

        expected_user = (
            os.environ.get("ADMIN_USERNAME")
            or os.environ.get("ROOT_ADMIN_EMAIL")
            or "admin"
        ).strip()
        expected_pass = (
            os.environ.get("ADMIN_PASSWORD")
            or os.environ.get("ROOT_ADMIN_PASSWORD")
            or "admin123"
        ).strip()
        admin_email = (
            os.environ.get("ROOT_ADMIN_EMAIL")
            or os.environ.get("MAIL_USERNAME")
            or "manjunatha65564@gmail.com"
        ).strip()

        if username and password and username == expected_user and password == expected_pass:
            otp_code, expires_at = generate_otp()
            try:
                send_otp_email(admin_email, "Administrator", otp_code)
            except Exception as exc:
                flash(f"Could not send Admin 2-Step OTP: {exc}", "error")
                return render_template("admin_login.html", next_url=next_url)

            session.clear()
            session.permanent = False
            session["pending_admin_user"] = username
            session["pending_admin_email"] = admin_email
            session["pending_admin_otp"] = otp_code
            session["pending_admin_expires"] = expires_at
            session["pending_admin_next"] = next_url
            flash(f"Step 1 verified. A 6-digit OTP was sent to {admin_email}.", "success")
            return redirect(url_for("admin_verify_otp"))

        flash("Invalid administrator username or password.", "error")

    return render_template("admin_login.html", next_url=next_url)


@app.route("/admin/verify-otp", methods=["GET", "POST"])
def admin_verify_otp():
    admin_email = session.get("pending_admin_email")
    expected_otp = session.get("pending_admin_otp")
    expires_at = session.get("pending_admin_expires")

    if not admin_email or not expected_otp or not expires_at:
        flash("Please complete Step 1 of Admin login first.", "error")
        return redirect(url_for("admin_login"))

    if request.method == "POST":
        entered_otp = (request.form.get("otp") or "").strip()
        if int(time.time()) > int(expires_at):
            session.clear()
            flash("Admin OTP expired. Please log in again.", "error")
            return redirect(url_for("admin_login"))

        if not secrets.compare_digest(entered_otp, str(expected_otp)):
            flash("Invalid 6-digit Admin OTP.", "error")
            return render_template("admin_verify_otp.html", email=admin_email)

        username = session.get("pending_admin_user", "admin")
        next_url = session.get("pending_admin_next") or url_for("index")

        session.clear()
        session.permanent = False
        session["is_admin"] = True
        session["user_name"] = username
        session["user_email"] = admin_email
        session["user_role"] = "admin"
        flash("2-Step Verification complete. Logged in as Administrator.", "success")
        return redirect(next_url)

    return render_template("admin_verify_otp.html", email=admin_email)


@app.route("/logout", methods=["GET", "POST"])
@app.route("/admin/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("student_login"))


@app.route("/")
@login_required
def index():
    db = get_db()
    role = current_role()
    student_email = (session.get("user_email") or "").strip().lower()
    student_course_id = session.get("course_id")
    student_semester = session.get("semester")
    is_scoped_student = (
        role == "student" and bool(student_course_id) and bool(student_semester)
    )

    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()

    if is_scoped_student:
        notices = db.execute(
            """
            SELECT n.*, c.code AS course_code
            FROM notices n
            LEFT JOIN courses c ON n.course_id = c.id
            WHERE n.audience_type = 'ALL'
               OR (n.audience_type = 'COURSE' AND n.course_id = ?)
               OR (n.audience_type = 'COURSE_SEM' AND n.course_id = ? AND n.semester = ?)
            ORDER BY n.created_at DESC, n.id DESC
            """,
            (student_course_id, student_course_id, student_semester),
        ).fetchall()
    else:
        notices = db.execute(
            """
            SELECT n.*, c.code AS course_code
            FROM notices n
            LEFT JOIN courses c ON n.course_id = c.id
            ORDER BY n.created_at DESC, n.id DESC
            """
        ).fetchall()

    if role == "student":
        marks = db.execute(
            """
            SELECT m.*, c.code AS course_code
            FROM internal_marks m
            JOIN courses c ON m.course_id = c.id
            WHERE m.student_email = ?
            ORDER BY m.id DESC
            """,
            (student_email,),
        ).fetchall()
        attendance_rows = db.execute(
            """
            SELECT a.*, c.code AS course_code
            FROM attendance_records a
            JOIN courses c ON a.course_id = c.id
            WHERE a.student_email = ?
            ORDER BY a.id DESC
            """,
            (student_email,),
        ).fetchall()
        raw_results = db.execute(
            """
            SELECT sr.*, c.code AS course_code
            FROM semester_results sr
            JOIN courses c ON sr.course_id = c.id
            WHERE sr.student_email = ?
            ORDER BY sr.semester ASC, sr.id ASC
            """,
            (student_email,),
        ).fetchall()
    else:
        marks = db.execute(
            """
            SELECT m.*, c.code AS course_code
            FROM internal_marks m
            JOIN courses c ON m.course_id = c.id
            ORDER BY m.id DESC
            """
        ).fetchall()
        attendance_rows = db.execute(
            """
            SELECT a.*, c.code AS course_code
            FROM attendance_records a
            JOIN courses c ON a.course_id = c.id
            ORDER BY a.id DESC
            """
        ).fetchall()
        raw_results = db.execute(
            """
            SELECT sr.*, c.code AS course_code
            FROM semester_results sr
            JOIN courses c ON sr.course_id = c.id
            ORDER BY sr.id DESC
            """
        ).fetchall()

    grouped_results_map = {}
    for r in raw_results:
        key = (r["student_email"], r["course_code"], r["semester"])
        if key not in grouped_results_map:
            grouped_results_map[key] = {
                "student_email": r["student_email"],
                "course_code": r["course_code"],
                "semester": r["semester"],
                "rows": [],
                "total_credits": 0.0,
                "weighted_points": 0.0,
                "all_pass": True,
            }
        grp = grouped_results_map[key]
        grp["rows"].append(r)
        cred = float(r["credits"] or 0.0)
        gp = float(r["grade_point"] or 0.0)
        grp["total_credits"] += cred
        grp["weighted_points"] += cred * gp
        if (r["status"] or "").upper() != "PASS":
            grp["all_pass"] = False

    semester_result_groups = []
    for grp in grouped_results_map.values():
        sgpa = (
            round(grp["weighted_points"] / grp["total_credits"], 2)
            if grp["total_credits"] > 0
            else 0.0
        )
        grp["sgpa"] = sgpa
        grp["overall_status"] = "PASS" if grp["all_pass"] and grp["rows"] else "FAIL"
        semester_result_groups.append(grp)

    if is_scoped_student:
        fees = db.execute(
            """
            SELECT f.*, c.code AS course_code
            FROM fee_items f
            LEFT JOIN courses c ON f.course_id = c.id
            WHERE (f.course_id IS NULL OR f.course_id = ?)
              AND (f.semester IS NULL OR f.semester = '' OR f.semester = ?)
            ORDER BY f.id DESC
            """,
            (student_course_id, student_semester),
        ).fetchall()
    else:
        fees = db.execute(
            """
            SELECT f.*, c.code AS course_code
            FROM fee_items f
            LEFT JOIN courses c ON f.course_id = c.id
            ORDER BY f.id DESC
            """
        ).fetchall()

    paid_fee_ids = set()
    if student_email:
        paid_rows = db.execute(
            "SELECT fee_id FROM fee_payments WHERE student_email = ?",
            (student_email,),
        ).fetchall()
        paid_fee_ids = {r["fee_id"] for r in paid_rows}

    return render_template(
        "index.html",
        courses=courses,
        notices=notices,
        marks=marks,
        attendance_rows=attendance_rows,
        semester_result_groups=semester_result_groups,
        fees=fees,
        paid_fee_ids=paid_fee_ids,
        is_scoped_student=is_scoped_student,
    )


@app.route("/admin/add-internal", methods=["POST"])
@admin_required
def admin_add_internal():
    db = get_db()
    student_email = (request.form.get("student_email") or "").strip().lower()
    course_id_raw = (request.form.get("course_id") or "").strip()
    semester = (request.form.get("semester") or "").strip()
    subject_name = (request.form.get("subject_name") or "").strip()
    marks_raw = (request.form.get("marks_obtained") or "").strip()
    max_raw = (request.form.get("max_marks") or "50").strip()

    try:
        marks_val = float(marks_raw)
        max_val = float(max_raw)
    except ValueError:
        marks_val = -1
        max_val = 0

    if (
        not student_email
        or not course_id_raw.isdigit()
        or semester not in SEMESTER_OPTIONS
        or not subject_name
        or marks_val < 0
        or max_val <= 0
    ):
        flash("Please fill valid internal marks details.", "error")
        return redirect(url_for("index"))

    db.execute(
        """
        INSERT INTO internal_marks (student_email, course_id, semester, subject_name, marks_obtained, max_marks)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (student_email, int(course_id_raw), semester, subject_name, marks_val, max_val),
    )
    db.commit()
    flash("Internal marks saved.", "success")
    return redirect(url_for("index"))


@app.route("/admin/add-attendance", methods=["POST"])
@admin_required
def admin_add_attendance():
    db = get_db()
    student_email = (request.form.get("student_email") or "").strip().lower()
    course_id_raw = (request.form.get("course_id") or "").strip()
    semester = (request.form.get("semester") or "").strip()
    subject_name = (request.form.get("subject_name") or "").strip()
    attended_raw = (request.form.get("attended_classes") or "").strip()
    total_raw = (request.form.get("total_classes") or "").strip()

    if (
        not student_email
        or not course_id_raw.isdigit()
        or semester not in SEMESTER_OPTIONS
        or not subject_name
        or not attended_raw.isdigit()
        or not total_raw.isdigit()
        or int(total_raw) <= 0
    ):
        flash("Please fill valid attendance details.", "error")
        return redirect(url_for("index"))

    db.execute(
        """
        INSERT INTO attendance_records (student_email, course_id, semester, subject_name, attended_classes, total_classes)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            student_email,
            int(course_id_raw),
            semester,
            subject_name,
            int(attended_raw),
            int(total_raw),
        ),
    )
    db.commit()
    flash("Attendance record saved.", "success")
    return redirect(url_for("index"))


@app.route("/admin/add-fee", methods=["POST"])
@admin_required
def admin_add_fee():
    db = get_db()
    title = (request.form.get("title") or "").strip()
    fee_category = (request.form.get("fee_category") or "").strip()
    amount_raw = (request.form.get("amount") or "").strip()
    course_id_raw = (request.form.get("course_id") or "").strip()
    semester = (request.form.get("semester") or "").strip()
    due_date = (request.form.get("due_date") or "").strip()
    admin_email = (session.get("user_email") or os.environ.get("ROOT_ADMIN_EMAIL") or "").strip().lower()

    try:
        amount_val = float(amount_raw)
    except ValueError:
        amount_val = 0

    if not title or fee_category not in FEE_CATEGORIES or amount_val <= 0:
        flash("Please provide fee title, category (University/Exam/Event), and valid amount.", "error")
        return redirect(url_for("index"))

    course_id = int(course_id_raw) if course_id_raw.isdigit() else None
    sem_val = semester if semester in SEMESTER_OPTIONS else None

    db.execute(
        """
        INSERT INTO fee_items (title, fee_category, amount, course_id, semester, due_date, admin_email)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (title, fee_category, amount_val, course_id, sem_val, due_date or None, admin_email or None),
    )
    db.commit()
    flash(f"{fee_category} item added.", "success")
    return redirect(url_for("index"))


@app.route("/admin/add-semester-result", methods=["POST"])
@admin_required
def admin_add_semester_result():
    db = get_db()
    student_email = (request.form.get("student_email") or "").strip().lower()
    course_id_raw = (request.form.get("course_id") or "").strip()
    semester = (request.form.get("semester") or "").strip()
    subject_code = (request.form.get("subject_code") or "").strip().upper()
    subject_name = (request.form.get("subject_name") or "").strip()
    letter_grade = (request.form.get("letter_grade") or "A").strip().upper()
    status = (request.form.get("status") or "PASS").strip().upper()

    try:
        credits = float((request.form.get("credits") or "4").strip())
        grade_point = float((request.form.get("grade_point") or "8").strip())
    except ValueError:
        credits = 0
        grade_point = -1

    if (
        not student_email
        or not course_id_raw.isdigit()
        or semester not in SEMESTER_OPTIONS
        or not subject_name
        or credits <= 0
        or grade_point < 0
    ):
        flash("Please enter valid semester result details.", "error")
        return redirect(url_for("index"))

    if status not in ("PASS", "FAIL"):
        status = "FAIL" if letter_grade in ("F", "AB") or grade_point == 0 else "PASS"

    db.execute(
        """
        INSERT INTO semester_results (
            student_email, course_id, semester, subject_code, subject_name,
            credits, grade_point, letter_grade, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            student_email,
            int(course_id_raw),
            semester,
            subject_code or None,
            subject_name,
            credits,
            grade_point,
            letter_grade,
            status,
        ),
    )
    db.commit()
    flash("Semester result row saved.", "success")
    return redirect(url_for("index"))


@app.route("/fees/pay/<int:fee_id>", methods=["POST"])
@login_required
def pay_fee(fee_id: int):
    db = get_db()
    student_email = (session.get("user_email") or "").strip().lower()
    student_name = session.get("user_name") or "User"

    fee = db.execute("SELECT id, title FROM fee_items WHERE id = ?", (fee_id,)).fetchone()
    if not fee:
        flash("Fee item not found.", "error")
        return redirect(url_for("index"))

    existing = db.execute(
        "SELECT receipt_no FROM fee_payments WHERE fee_id = ? AND student_email = ?",
        (fee_id, student_email),
    ).fetchone()
    receipt_no = (
        existing["receipt_no"]
        if existing and existing["receipt_no"]
        else f"CC-{fee_id}-{secrets.token_hex(3).upper()}"
    )

    db.execute(
        """
        INSERT INTO fee_payments (fee_id, student_email, student_name, receipt_no)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(fee_id, student_email) DO UPDATE SET
            receipt_no = COALESCE(fee_payments.receipt_no, excluded.receipt_no)
        """,
        (fee_id, student_email, student_name, receipt_no),
    )
    db.commit()
    flash(f"Payment completed for '{fee['title']}'. Receipt: {receipt_no}", "success")
    return redirect(url_for("index"))


@app.route("/fees/receipt/<int:fee_id>")
@login_required
def download_fee_receipt(fee_id: int):
    db = get_db()
    student_email = (session.get("user_email") or "").strip().lower()

    row = db.execute(
        """
        SELECT fp.student_name, fp.student_email, fp.receipt_no, fp.paid_at,
               fi.title, fi.fee_category, fi.amount, fi.semester, fi.admin_email,
               c.code AS course_code
        FROM fee_payments fp
        JOIN fee_items fi ON fp.fee_id = fi.id
        LEFT JOIN courses c ON fi.course_id = c.id
        WHERE fp.fee_id = ? AND fp.student_email = ?
        """,
        (fee_id, student_email),
    ).fetchone()

    if not row:
        flash("Payment receipt not found for your account.", "error")
        return redirect(url_for("index"))

    admin_mail = row["admin_email"] or os.environ.get("ROOT_ADMIN_EMAIL") or "N/A"
    pdf_bytes = build_receipt_pdf_bytes([
        "CAMPUSCONNECT - FEE PAYMENT RECEIPT",
        f"Receipt No: {row['receipt_no'] or f'CC-{fee_id}'}",
        f"Student Name: {row['student_name']}",
        f"Student Email: {row['student_email']}",
        f"Admin Email: {admin_mail}",
        f"Course / Semester: {row['course_code'] or 'All'} / {row['semester'] or 'All'}",
        f"Fee Category: {row['fee_category']}",
        f"Fee Title: {row['title']}",
        f"Amount Paid: INR {float(row['amount']):.2f}",
        f"Payment Date: {row['paid_at']}",
        "Status: PAID",
    ])

    filename = f"receipt_{row['receipt_no'] or fee_id}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/pyq-hub")
@login_required
def pyq_hub():
    db = get_db()
    role = current_role()
    student_course_id = session.get("course_id")
    student_semester = session.get("semester")
    is_scoped_student = (
        role == "student" and bool(student_course_id) and bool(student_semester)
    )

    q = (request.args.get("q") or "").strip()
    course_filter = (request.args.get("course_id") or "").strip()
    semester_filter = (request.args.get("semester") or "").strip()
    subject_id = (request.args.get("subject_id") or "").strip()
    res_type = (request.args.get("type") or "").strip()
    year = (request.args.get("year") or "").strip()

    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()

    if is_scoped_student:
        subjects = db.execute(
            """
            SELECT s.*, c.code AS course_code, c.name AS course_name
            FROM subjects s
            JOIN courses c ON s.course_id = c.id
            WHERE s.course_id = ? AND s.semester = ?
            ORDER BY s.name ASC
            """,
            (student_course_id, student_semester),
        ).fetchall()
    else:
        subj_sql = """
            SELECT s.*, c.code AS course_code, c.name AS course_name
            FROM subjects s
            JOIN courses c ON s.course_id = c.id
            WHERE 1=1
        """
        subj_params = []
        if course_filter.isdigit():
            subj_sql += " AND s.course_id = ?"
            subj_params.append(int(course_filter))
        if semester_filter in SEMESTER_OPTIONS:
            subj_sql += " AND s.semester = ?"
            subj_params.append(semester_filter)
        subj_sql += " ORDER BY c.code ASC, s.semester ASC, s.name ASC"
        subjects = db.execute(subj_sql, subj_params).fetchall()

    years_rows = db.execute(
        "SELECT DISTINCT year FROM resources WHERE year IS NOT NULL ORDER BY year DESC"
    ).fetchall()
    years = [row["year"] for row in years_rows]

    query = """
        SELECT
            r.*,
            s.name AS subject_name,
            s.code AS subject_code,
            s.semester AS subject_semester,
            s.course_id AS subject_course_id,
            c.code AS course_code,
            c.name AS course_name
        FROM resources r
        JOIN subjects s ON r.subject_id = s.id
        JOIN courses c ON s.course_id = c.id
        WHERE 1=1
    """
    params = []

    if is_scoped_student:
        query += " AND s.course_id = ? AND s.semester = ?"
        params.extend([student_course_id, student_semester])
    else:
        if course_filter.isdigit():
            query += " AND s.course_id = ?"
            params.append(int(course_filter))
        if semester_filter in SEMESTER_OPTIONS:
            query += " AND s.semester = ?"
            params.append(semester_filter)

    if q:
        like_q = f"%{q}%"
        query += """
            AND (
                r.title LIKE ?
                OR r.description LIKE ?
                OR r.original_filename LIKE ?
                OR s.name LIKE ?
                OR s.code LIKE ?
                OR c.code LIKE ?
            )
        """
        params.extend([like_q, like_q, like_q, like_q, like_q, like_q])

    if subject_id.isdigit():
        query += " AND r.subject_id = ?"
        params.append(int(subject_id))

    if res_type in ("Notes", "PYQ"):
        query += " AND r.resource_type = ?"
        params.append(res_type)

    if year.isdigit():
        query += " AND r.year = ?"
        params.append(int(year))

    query += " ORDER BY r.created_at DESC, r.id DESC"
    resources = db.execute(query, params).fetchall()

    return render_template(
        "pyq_hub.html",
        resources=resources,
        subjects=subjects,
        courses=courses,
        years=years,
        is_scoped_student=is_scoped_student,
        filters={
            "q": q,
            "course_id": course_filter,
            "semester": semester_filter,
            "subject_id": subject_id,
            "type": res_type,
            "year": year,
        },
    )


@app.route("/manage-staff", methods=["GET", "POST"])
@admin_required
def manage_staff():
    db = get_db()
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        role = (request.form.get("role") or "").strip().lower()

        if not name or not email or len(password) < 6 or role not in STAFF_ROLES:
            flash(
                "Provide Name, Email, Password (6+ chars), and Role (staff / hod / principal).",
                "error",
            )
        else:
            pw_hash = generate_password_hash(password)
            db.execute(
                """
                INSERT INTO users (name, email, password_hash, role, is_verified)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(email) DO UPDATE SET
                    name = excluded.name,
                    password_hash = excluded.password_hash,
                    role = excluded.role,
                    is_verified = 1
                """,
                (name, email, pw_hash, role),
            )
            db.commit()
            flash(
                f"Saved {role.upper()} account ({name} — {email}).",
                "success",
            )
            return redirect(url_for("manage_staff"))

    staff_list = db.execute(
        """
        SELECT id, name, email, role
        FROM users
        WHERE role IN ('staff', 'hod', 'principal')
        ORDER BY role ASC, name ASC
        """
    ).fetchall()
    return render_template("manage_staff.html", staff_list=staff_list)


@app.route("/admin/students", methods=["GET", "POST"])
@admin_required
def admin_students():
    db = get_db()
    if request.method == "POST":
        action = (request.form.get("action") or "").strip()
        student_id_raw = (request.form.get("student_id") or "").strip()
        if not student_id_raw.isdigit():
            flash("Invalid student selection.", "error")
            return redirect(url_for("admin_students"))

        student_id = int(student_id_raw)
        if action == "suspend":
            duration_type = (request.form.get("duration_type") or "permanent").strip()
            days_raw = (request.form.get("days") or "0").strip()
            now = int(time.time())

            if duration_type == "temporary" and days_raw.isdigit() and int(days_raw) > 0:
                until_ts = now + (int(days_raw) * 86400)
                db.execute(
                    "UPDATE users SET is_suspended = 1, suspended_until = ? WHERE id = ? AND role = 'student'",
                    (until_ts, student_id),
                )
                flash(f"Student suspended for {days_raw} day(s).", "success")
            else:
                db.execute(
                    "UPDATE users SET is_suspended = 1, suspended_until = NULL WHERE id = ? AND role = 'student'",
                    (student_id,),
                )
                flash("Student permanently suspended.", "success")
            db.commit()
        elif action == "unsuspend":
            db.execute(
                "UPDATE users SET is_suspended = 0, suspended_until = NULL WHERE id = ? AND role = 'student'",
                (student_id,),
            )
            db.commit()
            flash("Student suspension lifted.", "success")

        return redirect(url_for("admin_students"))

    students = db.execute(
        """
        SELECT u.id, u.name, u.email, u.semester, u.is_suspended, u.suspended_until,
               c.code AS course_code
        FROM users u
        LEFT JOIN courses c ON u.course_id = c.id
        WHERE u.role = 'student'
        ORDER BY u.id DESC
        """
    ).fetchall()
    return render_template("admin_students.html", students=students, now_ts=int(time.time()))


@app.route("/add-course", methods=["GET", "POST"])
@institutional_required
def add_course():
    db = get_db()
    if request.method == "POST":
        code = (request.form.get("code") or "").strip().upper()
        name = (request.form.get("name") or "").strip()
        total_sem_raw = (request.form.get("total_semesters") or "6").strip()
        total_semesters = int(total_sem_raw) if total_sem_raw.isdigit() else 6

        if not code or not name:
            flash("Course code and course name are required.", "error")
        else:
            try:
                db.execute(
                    "INSERT INTO courses (code, name, total_semesters) VALUES (?, ?, ?)",
                    (code, name, total_semesters),
                )
                db.commit()
                flash(f"Course '{code} — {name}' added.", "success")
                return redirect(url_for("add_course"))
            except sqlite3.IntegrityError:
                flash(f"Course '{code}' already exists.", "error")

    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()
    return render_template("add_course.html", courses=courses)


@app.route("/admin/delete-course/<int:course_id>", methods=["POST"])
@admin_required
def admin_delete_course(course_id: int):
    db = get_db()
    db.execute("DELETE FROM courses WHERE id = ?", (course_id,))
    db.commit()
    flash("Course deleted.", "success")
    return redirect(url_for("add_course"))


@app.route("/add-subject", methods=["GET", "POST"])
@institutional_required
def add_subject():
    db = get_db()
    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()

    if request.method == "POST":
        course_id_raw = (request.form.get("course_id") or "").strip()
        semester = (request.form.get("semester") or "").strip()
        name = (request.form.get("name") or "").strip()
        code = (request.form.get("code") or "").strip().upper()

        if not course_id_raw.isdigit() or semester not in SEMESTER_OPTIONS or not name:
            flash("Course, Semester, and Subject Name are required.", "error")
            subjects = db.execute(
                """
                SELECT s.*, c.code AS course_code
                FROM subjects s
                JOIN courses c ON s.course_id = c.id
                ORDER BY c.code ASC, s.semester ASC, s.name ASC
                """
            ).fetchall()
            return render_template("add_subject.html", courses=courses, subjects=subjects)

        try:
            db.execute(
                "INSERT INTO subjects (course_id, name, code, semester) VALUES (?, ?, ?, ?)",
                (int(course_id_raw), name, code, semester),
            )
            db.commit()
            flash(f"Subject '{name}' ({semester}) added.", "success")
            return redirect(url_for("add_subject"))
        except sqlite3.IntegrityError:
            flash("That subject already exists for this course and semester.", "error")

    subjects = db.execute(
        """
        SELECT s.*, c.code AS course_code
        FROM subjects s
        JOIN courses c ON s.course_id = c.id
        ORDER BY c.code ASC, s.semester ASC, s.name ASC
        """
    ).fetchall()
    return render_template("add_subject.html", courses=courses, subjects=subjects)


@app.route("/admin/delete-subject/<int:subject_id>", methods=["POST"])
@admin_required
def admin_delete_subject(subject_id: int):
    db = get_db()
    db.execute("DELETE FROM subjects WHERE id = ?", (subject_id,))
    db.commit()
    flash("Subject deleted.", "success")
    return redirect(url_for("add_subject"))


@app.route("/edit-subject/<int:subject_id>", methods=["GET", "POST"])
@institutional_required
def edit_subject(subject_id: int):
    db = get_db()
    subject = db.execute("SELECT * FROM subjects WHERE id = ?", (subject_id,)).fetchone()
    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()

    if not subject:
        flash("Subject not found.", "error")
        return redirect(url_for("pyq_hub"))

    if request.method == "POST":
        course_id_raw = (request.form.get("course_id") or "").strip()
        semester = (request.form.get("semester") or "").strip()
        name = (request.form.get("name") or "").strip()
        code = (request.form.get("code") or "").strip().upper()

        if not course_id_raw.isdigit() or semester not in SEMESTER_OPTIONS or not name:
            flash("Course, Semester, and Subject Name are required.", "error")
            return render_template("edit_subject.html", subject=subject, courses=courses)

        try:
            db.execute(
                """
                UPDATE subjects
                SET course_id = ?, name = ?, code = ?, semester = ?
                WHERE id = ?
                """,
                (int(course_id_raw), name, code, semester, subject_id),
            )
            db.commit()
            flash(f"Subject '{name}' updated.", "success")
            return redirect(url_for("pyq_hub"))
        except sqlite3.IntegrityError:
            flash("Duplicate subject for that course and semester.", "error")

    return render_template("edit_subject.html", subject=subject, courses=courses)


@app.route("/notices/new", methods=["GET", "POST"])
@institutional_required
def create_notice():
    db = get_db()
    courses = db.execute("SELECT * FROM courses ORDER BY code ASC").fetchall()

    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        message = (request.form.get("message") or "").strip()
        audience_type = (request.form.get("audience_type") or "ALL").strip()
        course_id_raw = (request.form.get("course_id") or "").strip()
        semester = (request.form.get("semester") or "").strip()

        if not title or not message:
            flash("Notice title and message are required.", "error")
            return render_template("create_notice.html", courses=courses)

        course_id = int(course_id_raw) if course_id_raw.isdigit() else None
        if audience_type == "ALL":
            course_id = None
            semester = None
        elif audience_type == "COURSE":
            if not course_id:
                flash("Select a course for course-level notices.", "error")
                return render_template("create_notice.html", courses=courses)
            semester = None
        elif audience_type == "COURSE_SEM":
            if not course_id or semester not in SEMESTER_OPTIONS:
                flash("Select both a course and a semester.", "error")
                return render_template("create_notice.html", courses=courses)
        else:
            audience_type = "ALL"
            course_id = None
            semester = None

        db.execute(
            """
            INSERT INTO notices (
                title, message, audience_type, course_id, semester, posted_by_role, posted_by_name
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                title,
                message,
                audience_type,
                course_id,
                semester,
                current_role(),
                session.get("user_name") or "Staff",
            ),
        )
        db.commit()
        flash("Notice published.", "success")
        return redirect(url_for("index"))

    return render_template("create_notice.html", courses=courses)


@app.route("/add", methods=["GET", "POST"])
@institutional_required
def add_resource():
    db = get_db()
    subjects = db.execute(
        """
        SELECT s.*, c.code AS course_code
        FROM subjects s
        JOIN courses c ON s.course_id = c.id
        ORDER BY c.code ASC, s.semester ASC, s.name ASC
        """
    ).fetchall()

    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        subject_id_raw = (request.form.get("subject_id") or "").strip()
        res_type = (request.form.get("resource_type") or "").strip()
        year_raw = (request.form.get("year") or "").strip()
        description = (request.form.get("description") or "").strip()
        resource_url = (request.form.get("resource_url") or "").strip()
        uploaded_file = request.files.get("file")

        if not title or not subject_id_raw.isdigit() or res_type not in ("Notes", "PYQ"):
            flash("Please provide a valid title, subject, and resource type (Notes or PYQ).", "error")
            return render_template("add_resource.html", subjects=subjects)

        has_file = bool(uploaded_file and uploaded_file.filename)
        has_url = bool(resource_url)
        if not has_file and not has_url:
            flash("Please upload a file OR paste a direct PDF link.", "error")
            return render_template("add_resource.html", subjects=subjects)

        subject_row = db.execute(
            "SELECT id FROM subjects WHERE id = ?", (int(subject_id_raw),)
        ).fetchone()
        if not subject_row:
            flash("Selected subject does not exist.", "error")
            return render_template("add_resource.html", subjects=subjects)

        year_val = int(year_raw) if year_raw.isdigit() else None
        stored_name = None
        clean_original = None

        if has_file:
            if not allowed_file(uploaded_file.filename):
                flash("Unsupported file type.", "error")
                return render_template("add_resource.html", subjects=subjects)

            clean_original = secure_filename(uploaded_file.filename) or "resource_file"
            ext = (
                clean_original.rsplit(".", 1)[1].lower()
                if "." in clean_original
                else "bin"
            )
            stored_name = f"{uuid.uuid4().hex}.{ext}"

            os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
            dest_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_name)
            uploaded_file.save(dest_path)

        db.execute(
            """
            INSERT INTO resources (
                subject_id, title, resource_type, year, description, file_path, original_filename, resource_url
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                subject_row["id"],
                title,
                res_type,
                year_val,
                description,
                stored_name,
                clean_original,
                resource_url or None,
            ),
        )
        db.commit()

        flash("Resource added to PYQ Hub!", "success")
        return redirect(url_for("pyq_hub"))

    return render_template("add_resource.html", subjects=subjects)


@app.route("/upvote/<int:resource_id>", methods=["POST"])
@login_required
def upvote_resource(resource_id: int):
    db = get_db()
    db.execute(
        "UPDATE resources SET upvotes = upvotes + 1 WHERE id = ?",
        (resource_id,),
    )
    db.commit()
    return redirect(request.referrer or url_for("pyq_hub"))


@app.route("/delete/<int:resource_id>", methods=["POST"])
@admin_required
def delete_resource(resource_id: int):
    db = get_db()
    row = db.execute(
        "SELECT file_path FROM resources WHERE id = ?", (resource_id,)
    ).fetchone()
    if row:
        if row["file_path"]:
            safe_name = os.path.basename(row["file_path"])
            file_full_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
            if os.path.isfile(file_full_path):
                try:
                    os.remove(file_full_path)
                except OSError:
                    pass
        db.execute("DELETE FROM resources WHERE id = ?", (resource_id,))
        db.commit()
        flash("Resource deleted.", "success")
    else:
        flash("Resource not found.", "error")

    return redirect(request.referrer or url_for("pyq_hub"))


@app.route("/files/<path:filename>")
@login_required
def serve_file(filename: str):
    safe_name = os.path.basename(filename)
    full_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
    if not os.path.isfile(full_path):
        flash("Requested file was not found.", "error")
        return redirect(url_for("pyq_hub"))

    as_download = request.args.get("download") == "1"
    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        safe_name,
        as_attachment=as_download,
    )


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
