"""SafeSubmit v0 — Phiên bản baseline đơn tệp phục vụ Lab 1 (Kỹ thuật lập trình an toàn).

CẢNH BÁO: Tệp này cố ý giữ nguyên các lỗ hổng điển hình (# V01 - # V16) để thực hành rà soát bảo mật.
Chỉ chạy cục bộ trên http://127.0.0.1:5000.
"""

from __future__ import annotations

import csv
import hashlib
import io
import os
import pickle
import sqlite3
from datetime import UTC, datetime

from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template_string,
    request,
    send_file,
    session,
    url_for,
)
from markupsafe import Markup

app = Flask(__name__)

# V11: SECRET_KEY cố định yếu và cookie phiên thiếu cờ bảo vệ
app.config["SECRET_KEY"] = "safesubmit-dev-secret-123"  # V11
app.config["SESSION_COOKIE_HTTPONLY"] = False  # V11
app.config["SESSION_COOKIE_SECURE"] = False  # V11
app.config["SESSION_COOKIE_SAMESITE"] = None  # V11

# V13: Không cấu hình giới hạn dung lượng upload (MAX_CONTENT_LENGTH)
app.config["MAX_CONTENT_LENGTH"] = None  # V13

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def get_db_path() -> str:
    """Đọc đường dẫn SQLite từ biến môi trường SS_DB (mặc định 'safesubmit.db')."""
    return os.environ.get("SS_DB", "safesubmit.db")


def get_upload_dir() -> str:
    """Thư mục lưu tệp bài nộp."""
    upload_dir = os.environ.get("SS_UPLOAD_DIR", os.path.join(BASE_DIR, "uploads"))
    os.makedirs(upload_dir, exist_ok=True)
    return upload_dir


def get_db() -> sqlite3.Connection:
    """Mở kết nối SQLite với row_factory dạng dict."""
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    """Băm mật khẩu bằng MD5 không muối."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # V03


def log_audit(conn: sqlite3.Connection, username: str, action: str, detail: str = "") -> None:
    """Ghi nhận sự kiện vào bảng audit_logs."""
    now = datetime.now(UTC).isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO audit_logs (username, action, detail, created_at) VALUES (?, ?, ?, ?)",
        (username, action, detail, now),
    )


def init_db() -> None:
    """Khởi tạo cấu trúc bảng SQLite và tài khoản mẫu nếu chưa có."""
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'student',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                max_score REAL NOT NULL DEFAULT 10.0,
                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assignment_id INTEGER NOT NULL,
                student_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                score REAL,
                comment TEXT NOT NULL DEFAULT '',
                submitted_at TEXT NOT NULL,
                FOREIGN KEY (assignment_id) REFERENCES assignments(id),
                FOREIGN KEY (student_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS announcements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                rendered_body TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )

        existing = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing == 0:
            now = datetime.now(UTC).isoformat(timespec="seconds")
            conn.execute(
                "INSERT INTO users (username, password_hash, role, active, created_at) "
                "VALUES (?, ?, ?, 1, ?)",
                ("admin", hash_password("admin123"), "admin", now),
            )
            conn.execute(
                "INSERT INTO users (username, password_hash, role, active, created_at) "
                "VALUES (?, ?, ?, 1, ?)",
                ("teacher", hash_password("teacher123"), "teacher", now),
            )
            conn.commit()


def ensure_db() -> None:
    """Đảm bảo CSDL đã được khởi tạo trước khi xử lý yêu cầu."""
    init_db()


BASE_HTML = """
<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>SafeSubmit v0</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 960px; margin: 24px auto; padding: 0 16px; }
    nav { background: #f3f4f6; padding: 10px 14px; border-radius: 6px; margin-bottom: 18px; }
    nav a { margin-right: 12px; text-decoration: none; color: #1d4ed8; }
    .flash { padding: 8px 12px; background: #fef3c7; border: 1px solid #f59e0b; margin-bottom: 12px; }
    .card { border: 1px solid #d1d5db; border-radius: 6px; padding: 14px; margin-bottom: 14px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; }
    th, td { border: 1px solid #e5e7eb; padding: 6px 8px; text-align: left; }
    input, textarea, select { margin: 4px 0 10px 0; padding: 6px; width: 100%; box-sizing: border-box; }
    button { padding: 7px 14px; cursor: pointer; }
  </style>
</head>
<body>
  <nav>
    <strong>SafeSubmit v0</strong> |
    {% if session.get('user_id') %}
      <span>Xin chào: <b>{{ session.get('username') }}</b> ({{ session.get('role') }})</span> |
      <a href="{{ url_for('index') }}">Trang chủ</a>
      {% if session.get('role') in ('teacher', 'admin') %}
        <a href="{{ url_for('search_submissions') }}">Tìm & Chấm bài</a>
        <a href="{{ url_for('export_csv') }}">Xuất CSV</a>
        <a href="{{ url_for('backup_page') }}">Sao lưu</a>
      {% endif %}
      {% if session.get('role') == 'admin' %}
        <a href="{{ url_for('admin_users') }}">Người dùng</a>
        <a href="{{ url_for('admin_audit') }}">Audit Log</a>
      {% endif %}
      <a href="{{ url_for('logout') }}">Đăng xuất</a>
    {% else %}
      <a href="{{ url_for('login') }}">Đăng nhập</a>
      <a href="{{ url_for('register') }}">Đăng ký</a>
    {% endif %}
  </nav>
  {% with messages = get_flashed_messages() %}
    {% if messages %}
      {% for msg in messages %}
        <div class="flash">{{ msg }}</div>
      {% endfor %}
    {% endif %}
  {% endwith %}
  {{ content }}
</body>
</html>
"""


def render_page(body_template: str, **context: object) -> str:
    """Render nội dung trang bên trong khung HTML chung."""
    inner = render_template_string(body_template, **context)
    return render_template_string(BASE_HTML, content=Markup(inner))


def current_user_required() -> bool:
    """Kiểm tra người dùng đã đăng nhập chưa."""
    return "user_id" in session


@app.route("/")
def index():
    ensure_db()
    if not current_user_required():
        return redirect(url_for("login"))

    with get_db() as conn:
        assignments = conn.execute(
            "SELECT a.*, u.username AS teacher_name FROM assignments a "
            "JOIN users u ON a.created_by = u.id ORDER BY a.id DESC"
        ).fetchall()
        announcements = conn.execute(
            "SELECT * FROM announcements ORDER BY id DESC LIMIT 10"
        ).fetchall()
        my_submissions = conn.execute(
            "SELECT s.*, a.title AS assignment_title FROM submissions s "
            "JOIN assignments a ON s.assignment_id = a.id "
            "WHERE s.student_id = ? ORDER BY s.id DESC",
            (session["user_id"],),
        ).fetchall()

    # V02: Hiển thị trực tiếp ghi chú và nhận xét không thoát HTML
    rendered_subs = []
    for sub in my_submissions:
        rendered_subs.append(
            {
                "id": sub["id"],
                "assignment_title": sub["assignment_title"],
                "filename": sub["filename"],
                "note": Markup(sub["note"]),  # V02
                "score": sub["score"],
                "comment": Markup(sub["comment"]),  # V02
                "submitted_at": sub["submitted_at"],
            }
        )

    body = """
    <h2>Bảng điều khiển</h2>
    {% if session.get('role') in ('teacher', 'admin') %}
      <div class="card">
        <h3>Tạo bài tập mới</h3>
        <form method="post" action="{{ url_for('create_assignment') }}">
          <label>Tiêu đề</label>
          <input type="text" name="title" required>
          <label>Mô tả</label>
          <textarea name="description" rows="2" required></textarea>
          <label>Điểm tối đa</label>
          <input type="number" step="0.5" name="max_score" value="10">
          <button type="submit">Tạo bài tập</button>
        </form>
      </div>
      <div class="card">
        <h3>Đăng thông báo</h3>
        <form method="post" action="{{ url_for('create_announcement') }}">
          <label>Tiêu đề</label>
          <input type="text" name="title" required>
          <label>Mẫu thông báo (hỗ trợ {user}, {title})</label>
          <textarea name="template_body" rows="2" required></textarea>
          <button type="submit">Đăng thông báo</button>
        </form>
      </div>
    {% endif %}

    <div class="card">
      <h3>Thông báo mới</h3>
      {% for ann in announcements %}
        <p><strong>{{ ann['title'] }}</strong> ({{ ann['created_by'] }} - {{ ann['created_at'] }}):
        {{ ann['rendered_body'] }}</p>
      {% else %}
        <p>Chưa có thông báo.</p>
      {% endfor %}
    </div>

    <div class="card">
      <h3>Danh sách bài tập</h3>
      {% for a in assignments %}
        <div style="margin-bottom:10px;">
          <strong>{{ a['title'] }}</strong> (Điểm tối đa: {{ a['max_score'] }}, GV: {{ a['teacher_name'] }})
          — <a href="{{ url_for('view_assignment', assignment_id=a['id']) }}">Xem & Nộp bài</a>
          <div>{{ a['description'] }}</div>
        </div>
      {% else %}
        <p>Chưa có bài tập nào.</p>
      {% endfor %}
    </div>

    {% if session.get('role') == 'student' %}
    <div class="card">
      <h3>Bài đã nộp của tôi</h3>
      <table>
        <tr><th>ID</th><th>Bài tập</th><th>Tệp</th><th>Ghi chú</th><th>Điểm</th><th>Nhận xét</th><th>Chi tiết</th></tr>
        {% for s in my_submissions %}
          <tr>
            <td>{{ s['id'] }}</td>
            <td>{{ s['assignment_title'] }}</td>
            <td>{{ s['filename'] }}</td>
            <td>{{ s['note'] }}</td>
            <td>{{ s['score'] if s['score'] is not none else 'Chưa chấm' }}</td>
            <td>{{ s['comment'] }}</td>
            <td><a href="{{ url_for('view_submission', sub_id=s['id']) }}">Xem</a></td>
          </tr>
        {% else %}
          <tr><td colspan="7">Chưa có bài nộp.</td></tr>
        {% endfor %}
      </table>
    </div>
    {% endif %}
    """
    return render_page(
        body,
        assignments=assignments,
        announcements=announcements,
        my_submissions=rendered_subs,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    ensure_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "student").strip() or "student"
        if role not in ("student", "teacher"):
            role = "student"

        if not username or not password:
            flash("Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.")
            return redirect(url_for("register"))

        pw_hash = hash_password(password)
        now = datetime.now(UTC).isoformat(timespec="seconds")

        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, active, created_at) "
                    "VALUES (?, ?, ?, 1, ?)",
                    (username, pw_hash, role, now),
                )
                log_audit(conn, username, "register", f"role={role}")
                conn.commit()
            flash("Đăng ký thành công. Vui lòng đăng nhập.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Tên đăng nhập đã tồn tại.")
            return redirect(url_for("register"))

    body = """
    <div class="card">
      <h2>Đăng ký tài khoản</h2>
      <form method="post">
        <label>Tên đăng nhập</label>
        <input type="text" name="username" required>
        <label>Mật khẩu</label>
        <input type="password" name="password" required>
        <label>Vai trò</label>
        <select name="role">
          <option value="student">Sinh viên (student)</option>
          <option value="teacher">Giảng viên (teacher)</option>
        </select>
        <button type="submit">Đăng ký</button>
      </form>
    </div>
    """
    return render_page(body)


@app.route("/login", methods=["GET", "POST"])
def login():
    ensure_db()
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        pw_hash = hash_password(password)

        # V01: SQL Injection bằng ghép chuỗi trực tiếp ở đăng nhập
        query = (
            f"SELECT id, username, role, active FROM users "  # V01
            f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"  # V01
        )
        with get_db() as conn:
            user = conn.execute(query).fetchone()  # V01
            if user and user["active"]:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                log_audit(conn, user["username"], "login", "success")
                conn.commit()
                return redirect(url_for("index"))

            log_audit(conn, username, "login", "failed")
            conn.commit()

        flash("Sai tên đăng nhập, mật khẩu hoặc tài khoản đã bị khóa.")
        return redirect(url_for("login"))

    body = """
    <div class="card">
      <h2>Đăng nhập</h2>
      <form method="post">
        <label>Tên đăng nhập</label>
        <input type="text" name="username" required>
        <label>Mật khẩu</label>
        <input type="password" name="password" required>
        <button type="submit">Đăng nhập</button>
      </form>
    </div>
    """
    return render_page(body)


@app.route("/logout")
def logout():
    ensure_db()
    username = session.get("username")
    if username:
        with get_db() as conn:
            log_audit(conn, username, "logout", "")
            conn.commit()
    session.clear()
    return redirect(url_for("login"))


@app.route("/assignments/create", methods=["POST"])
def create_assignment():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    max_score = float(request.form.get("max_score", 10.0) or 10.0)
    now = datetime.now(UTC).isoformat(timespec="seconds")

    with get_db() as conn:
        conn.execute(
            "INSERT INTO assignments (title, description, max_score, created_by, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (title, description, max_score, session["user_id"], now),
        )
        log_audit(conn, session["username"], "create_assignment", title)
        conn.commit()

    flash("Đã tạo bài tập mới.")
    return redirect(url_for("index"))


@app.route("/announcements/create", methods=["POST"])
def create_announcement():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    title = request.form.get("title", "").strip()
    template_body = request.form.get("template_body", "")
    user = session.get("username", "")

    # V16: Dùng str.format() trực tiếp với chuỗi mẫu do người dùng nhập
    rendered_body = template_body.format(user=user, title=title)  # V16
    now = datetime.now(UTC).isoformat(timespec="seconds")

    with get_db() as conn:
        conn.execute(
            "INSERT INTO announcements (title, rendered_body, created_by, created_at) "
            "VALUES (?, ?, ?, ?)",
            (title, rendered_body, user, now),
        )
        log_audit(conn, user, "create_announcement", title)
        conn.commit()

    flash("Đã đăng thông báo.")
    return redirect(url_for("index"))


@app.route("/assignments/<int:assignment_id>")
def view_assignment(assignment_id: int):
    ensure_db()
    if not current_user_required():
        return redirect(url_for("login"))

    with get_db() as conn:
        assignment = conn.execute(
            "SELECT * FROM assignments WHERE id = ?", (assignment_id,)
        ).fetchone()
        if not assignment:
            return Response("Not found", status=404)

        subs = conn.execute(
            "SELECT * FROM submissions WHERE assignment_id = ? AND student_id = ? ORDER BY id DESC",
            (assignment_id, session["user_id"]),
        ).fetchall()

    body = """
    <div class="card">
      <h2>{{ assignment['title'] }}</h2>
      <p>{{ assignment['description'] }}</p>
      <p>Điểm tối đa: <b>{{ assignment['max_score'] }}</b> | Số lần đã nộp: <b>{{ subs|length }}/3</b></p>
      <form method="post" action="{{ url_for('submit_assignment', assignment_id=assignment['id']) }}" enctype="multipart/form-data">
        <label>Tệp bài nộp</label>
        <input type="file" name="file" required>
        <label>Ghi chú</label>
        <textarea name="note" rows="2"></textarea>
        <button type="submit">Nộp bài</button>
      </form>
    </div>
    """
    return render_page(body, assignment=assignment, subs=subs)


@app.route("/assignments/<int:assignment_id>/submit", methods=["POST"])
def submit_assignment(assignment_id: int):
    ensure_db()
    if not current_user_required():
        return redirect(url_for("login"))

    uploaded_file = request.files.get("file")
    note = request.form.get("note", "")

    if not uploaded_file or not uploaded_file.filename:
        flash("Vui lòng chọn tệp để nộp.")
        return redirect(url_for("view_assignment", assignment_id=assignment_id))

    with get_db() as conn:
        # V12: Race condition — kiểm tra COUNT(*) tách biệt với INSERT không có lock giao dịch
        count = conn.execute(  # V12
            "SELECT COUNT(*) FROM submissions WHERE assignment_id = ? AND student_id = ?",
            (assignment_id, session["user_id"]),
        ).fetchone()[0]
        if count >= 3:
            flash("Đã vượt quá giới hạn tối đa 3 lần nộp bài.")
            return redirect(url_for("view_assignment", assignment_id=assignment_id))

        # V04: Dùng nguyên tên file từ client không làm sạch (Path Traversal)
        # V13: Không kiểm tra phần mở rộng / định dạng tệp được phép
        filename = uploaded_file.filename  # V04  # V13
        filepath = os.path.join(get_upload_dir(), filename)  # V04

        # V07: Lỗi TOCTOU — kiểm tra tồn tại tệp trước khi ghi
        if os.path.exists(filepath):  # V07
            os.remove(filepath)
        uploaded_file.save(filepath)

        now = datetime.now(UTC).isoformat(timespec="seconds")
        conn.execute(  # V12
            "INSERT INTO submissions (assignment_id, student_id, filename, note, submitted_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (assignment_id, session["user_id"], filename, note, now),
        )
        log_audit(conn, session["username"], "submit_assignment", f"assignment_id={assignment_id}")
        conn.commit()

    flash("Nộp bài thành công.")
    return redirect(url_for("index"))


@app.route("/submissions/<int:sub_id>")
def view_submission(sub_id: int):
    ensure_db()
    if not current_user_required():
        return redirect(url_for("login"))

    # V05: IDOR — truy vấn và hiển thị bài nộp theo ID mà không kiểm tra chủ sở hữu
    with get_db() as conn:
        sub = conn.execute(  # V05
            "SELECT s.*, u.username AS student_name, a.title AS assignment_title, a.max_score "
            "FROM submissions s "
            "JOIN users u ON s.student_id = u.id "
            "JOIN assignments a ON s.assignment_id = a.id "
            "WHERE s.id = ?",
            (sub_id,),
        ).fetchone()

    if not sub:
        return Response("Not found", status=404)

    # V02: Render trực tiếp ghi chú và nhận xét vào HTML
    raw_note = Markup(sub["note"])  # V02
    raw_comment = Markup(sub["comment"])  # V02

    # V06: Form POST chấm điểm thiếu CSRF token
    body = """
    <div class="card">
      <h2>Bài nộp #{{ sub['id'] }} — {{ sub['assignment_title'] }}</h2>
      <p>Sinh viên: <b>{{ sub['student_name'] }}</b></p>
      <p>Tệp: <a href="{{ url_for('download_submission', sub_id=sub['id']) }}">{{ sub['filename'] }}</a></p>
      <p>Ghi chú: {{ raw_note }}</p>
      <p>Điểm: <b>{{ sub['score'] if sub['score'] is not none else 'Chưa chấm' }}</b> / {{ sub['max_score'] }}</p>
      <p>Nhận xét: {{ raw_comment }}</p>

      {% if session.get('role') in ('teacher', 'admin') %}
      <hr>
      <h3>Chấm điểm</h3>
      <form method="post" action="{{ url_for('grade_submission', sub_id=sub['id']) }}"> <!-- V06 -->
        <label>Điểm</label>
        <input type="number" step="0.5" name="score" value="{{ sub['score'] if sub['score'] is not none else '' }}" required>
        <label>Nhận xét</label>
        <textarea name="comment" rows="3">{{ sub['comment'] }}</textarea>
        <button type="submit">Lưu điểm</button>
      </form>
      {% endif %}
    </div>
    """
    return render_page(body, sub=sub, raw_note=raw_note, raw_comment=raw_comment)


@app.route("/submissions/<int:sub_id>/download")
def download_submission(sub_id: int):
    ensure_db()
    if not current_user_required():
        return redirect(url_for("login"))

    with get_db() as conn:
        sub = conn.execute("SELECT * FROM submissions WHERE id = ?", (sub_id,)).fetchone()  # V05
    if not sub:
        return Response("Not found", status=404)

    # V04: Path Traversal khi ghép trực tiếp tên tệp lưu từ client để tải xuống
    filepath = os.path.join(get_upload_dir(), sub["filename"])  # V04
    return send_file(filepath, as_attachment=True)  # V04


@app.route("/submissions/<int:sub_id>/grade", methods=["POST"])
def grade_submission(sub_id: int):
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    # V06: Không kiểm tra CSRF token ở endpoint POST chấm điểm
    # V09: Không kiểm tra miền giá trị điểm (cho phép điểm âm hoặc vượt max_score)
    score = float(request.form.get("score", 0))  # V06  # V09
    comment = request.form.get("comment", "")

    with get_db() as conn:
        conn.execute(
            "UPDATE submissions SET score = ?, comment = ? WHERE id = ?",
            (score, comment, sub_id),
        )
        log_audit(conn, session["username"], "grade_submission", f"sub_id={sub_id}, score={score}")
        conn.commit()

    flash("Đã lưu điểm và nhận xét.")
    return redirect(url_for("view_submission", sub_id=sub_id))


@app.route("/submissions/search")
def search_submissions():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    q = request.args.get("q", "")

    # V01: SQL Injection bằng ghép chuỗi ở chức năng tìm kiếm bài nộp
    sql = (
        "SELECT s.*, u.username AS student_name, a.title AS assignment_title "
        "FROM submissions s "
        "JOIN users u ON s.student_id = u.id "
        "JOIN assignments a ON s.assignment_id = a.id "
        f"WHERE u.username LIKE '%{q}%' OR s.note LIKE '%{q}%' "  # V01
        "ORDER BY s.id DESC"
    )
    with get_db() as conn:
        rows = conn.execute(sql).fetchall()  # V01

    # V02: Render thẳng từ khóa tìm kiếm và ghi chú vào HTML (XSS)
    raw_q = Markup(q)  # V02
    results = [
        {
            "id": r["id"],
            "student_name": r["student_name"],
            "assignment_title": r["assignment_title"],
            "note": Markup(r["note"]),  # V02
            "score": r["score"],
        }
        for r in rows
    ]

    body = """
    <div class="card">
      <h2>Tìm kiếm bài nộp</h2>
      <form method="get">
        <input type="text" name="q" value="" placeholder="Nhập tên sinh viên hoặc ghi chú...">
        <button type="submit">Tìm kiếm</button>
      </form>
      {% if q %}
        <p>Kết quả cho từ khóa: <b>{{ raw_q }}</b></p>
      {% endif %}
      <table>
        <tr><th>ID</th><th>Sinh viên</th><th>Bài tập</th><th>Ghi chú</th><th>Điểm</th><th>Hành động</th></tr>
        {% for r in results %}
          <tr>
            <td>{{ r['id'] }}</td>
            <td>{{ r['student_name'] }}</td>
            <td>{{ r['assignment_title'] }}</td>
            <td>{{ r['note'] }}</td>
            <td>{{ r['score'] if r['score'] is not none else 'Chưa chấm' }}</td>
            <td><a href="{{ url_for('view_submission', sub_id=r['id']) }}">Xem / Chấm</a></td>
          </tr>
        {% else %}
          <tr><td colspan="6">Không có kết quả.</td></tr>
        {% endfor %}
      </table>
    </div>
    """
    return render_page(body, q=q, raw_q=raw_q, results=results)


@app.route("/export/csv")
def export_csv():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    with get_db() as conn:
        rows = conn.execute(
            "SELECT s.id, u.username, a.title, s.filename, s.note, s.score, s.comment "
            "FROM submissions s "
            "JOIN users u ON s.student_id = u.id "
            "JOIN assignments a ON s.assignment_id = a.id "
            "ORDER BY s.id ASC"
        ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "student", "assignment", "filename", "note", "score", "comment"])
    for r in rows:
        # V14: Xuất CSV trực tiếp không vô hiệu hóa công thức (CSV Injection)
        writer.writerow([r["id"], r["username"], r["title"], r["filename"], r["note"], r["score"], r["comment"]])  # V14

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=submissions.csv"},
    )


@app.route("/backup", methods=["GET"])
def backup_page():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    body = """
    <div class="card">
      <h2>Sao lưu & Khôi phục dữ liệu</h2>
      <p><a href="{{ url_for('export_backup') }}">Tải tệp sao lưu (.pkl)</a></p>
      <hr>
      <form method="post" action="{{ url_for('import_backup') }}" enctype="multipart/form-data">
        <label>Chọn tệp sao lưu (.pkl)</label>
        <input type="file" name="backup_file" required>
        <button type="submit">Nhập sao lưu</button>
      </form>
    </div>
    """
    return render_page(body)


@app.route("/backup/export", methods=["GET"])
def export_backup():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    with get_db() as conn:
        announcements = [
            dict(r) for r in conn.execute("SELECT title, rendered_body, created_by, created_at FROM announcements").fetchall()
        ]
    payload = pickle.dumps({"announcements": announcements})
    return Response(
        payload,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": "attachment; filename=safesubmit_backup.pkl"},
    )


@app.route("/backup/import", methods=["POST"])
def import_backup():
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    backup_file = request.files.get("backup_file")
    if not backup_file:
        flash("Thiếu tệp sao lưu.")
        return redirect(url_for("backup_page"))

    raw_bytes = backup_file.read()
    # V08: Deserialization không an toàn dùng pickle.loads trên dữ liệu tải lên
    data = pickle.loads(raw_bytes)  # V08

    imported_count = 0
    if isinstance(data, dict) and isinstance(data.get("announcements"), list):
        with get_db() as conn:
            for item in data["announcements"]:
                conn.execute(
                    "INSERT INTO announcements (title, rendered_body, created_by, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        item.get("title", ""),
                        item.get("rendered_body", ""),
                        item.get("created_by", session["username"]),
                        item.get("created_at", datetime.now(UTC).isoformat(timespec="seconds")),
                    ),
                )
                imported_count += 1
            log_audit(conn, session["username"], "import_backup", f"count={imported_count}")
            conn.commit()

    flash(f"Đã khôi phục {imported_count} bản ghi.")
    return redirect(url_for("backup_page"))


@app.route("/admin/users")
def admin_users():
    ensure_db()
    if session.get("role") != "admin":
        return Response("Forbidden", status=403)

    with get_db() as conn:
        users = conn.execute(
            "SELECT id, username, role, active, created_at FROM users ORDER BY id ASC"
        ).fetchall()

    body = """
    <div class="card">
      <h2>Quản lý người dùng</h2>
      <table>
        <tr><th>ID</th><th>Tên đăng nhập</th><th>Vai trò</th><th>Trạng thái</th><th>Cập nhật</th></tr>
        {% for u in users %}
          <tr>
            <td>{{ u['id'] }}</td>
            <td>{{ u['username'] }}</td>
            <td>{{ u['role'] }}</td>
            <td>{{ 'Hoạt động' if u['active'] else 'Khóa' }}</td>
            <td>
              <form method="post" action="{{ url_for('admin_update_user', user_id=u['id']) }}" style="display:flex; gap:6px;">
                <select name="role">
                  <option value="student" {% if u['role']=='student' %}selected{% endif %}>student</option>
                  <option value="teacher" {% if u['role']=='teacher' %}selected{% endif %}>teacher</option>
                  <option value="admin" {% if u['role']=='admin' %}selected{% endif %}>admin</option>
                </select>
                <select name="active">
                  <option value="1" {% if u['active'] %}selected{% endif %}>Hoạt động</option>
                  <option value="0" {% if not u['active'] %}selected{% endif %}>Khóa</option>
                </select>
                <button type="submit">Lưu</button>
              </form>
            </td>
          </tr>
        {% endfor %}
      </table>
    </div>
    """
    return render_page(body, users=users)


@app.route("/admin/users/<int:user_id>/update", methods=["POST"])
def admin_update_user(user_id: int):
    ensure_db()
    if session.get("role") != "admin":
        return Response("Forbidden", status=403)

    role = request.form.get("role", "student")
    active = int(request.form.get("active", "1"))

    with get_db() as conn:
        conn.execute(
            "UPDATE users SET role = ?, active = ? WHERE id = ?",
            (role, active, user_id),
        )
        log_audit(conn, session["username"], "admin_update_user", f"user_id={user_id}, role={role}, active={active}")
        conn.commit()

    flash("Đã cập nhật người dùng.")
    return redirect(url_for("admin_users"))


@app.route("/admin/audit")
def admin_audit():
    ensure_db()
    if session.get("role") != "admin":
        return Response("Forbidden", status=403)

    with get_db() as conn:
        logs = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()

    body = """
    <div class="card">
      <h2>Nhật ký Audit Log</h2>
      <table>
        <tr><th>ID</th><th>Thời gian</th><th>Người dùng</th><th>Hành động</th><th>Chi tiết</th></tr>
        {% for log in logs %}
          <tr>
            <td>{{ log['id'] }}</td>
            <td>{{ log['created_at'] }}</td>
            <td>{{ log['username'] }}</td>
            <td>{{ log['action'] }}</td>
            <td>{{ log['detail'] }}</td>
          </tr>
        {% endfor %}
      </table>
    </div>
    """
    return render_page(body, logs=logs)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)  # V10
