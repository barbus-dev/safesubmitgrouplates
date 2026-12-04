"""Module chấm điểm, nhận xét, tìm kiếm bài nộp và xuất báo cáo CSV (giữ nguyên baseline v0)."""

import csv
import io
from datetime import UTC, datetime

from flask import Blueprint, Response, flash, redirect, request, session, url_for
from markupsafe import Markup

from .db import ensure_db, get_db, log_audit
from .ui import render_page
from .validators import (
    passthrough_csv_cell,
    passthrough_score,
    render_announcement_body,
)

bp = Blueprint("grading", __name__)


@bp.route("/assignments/create", methods=["POST"])
def create_assignment():
    """Giảng viên/Admin tạo bài tập mới."""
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
    return redirect(url_for("submissions.index"))


@bp.route("/announcements/create", methods=["POST"])
def create_announcement():
    """Giảng viên/Admin tạo thông báo từ chuỗi mẫu."""
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    title = request.form.get("title", "").strip()
    template_body = request.form.get("template_body", "")
    user = session.get("username", "")

    # V16: Dùng str.format() trực tiếp với chuỗi mẫu do người dùng nhập
    rendered_body = render_announcement_body(template_body, user=user, title=title)  # V16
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
    return redirect(url_for("submissions.index"))


@bp.route("/submissions/<int:sub_id>/grade", methods=["POST"])
def grade_submission(sub_id: int):
    """Lưu điểm và nhận xét cho bài nộp."""
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    # V06: Không kiểm tra CSRF token ở endpoint POST chấm điểm
    # V09: Không kiểm tra miền giá trị điểm (cho phép điểm âm hoặc vượt max_score)
    score = passthrough_score(request.form.get("score", 0))  # V06  # V09
    comment = request.form.get("comment", "")

    with get_db() as conn:
        conn.execute(
            "UPDATE submissions SET score = ?, comment = ? WHERE id = ?",
            (score, comment, sub_id),
        )
        log_audit(conn, session["username"], "grade_submission", f"sub_id={sub_id}, score={score}")
        conn.commit()

    flash("Đã lưu điểm và nhận xét.")
    return redirect(url_for("submissions.view_submission", sub_id=sub_id))


@bp.route("/submissions/search")
def search_submissions():
    """Tìm kiếm bài nộp theo tên sinh viên hoặc ghi chú."""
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
            <td><a href="{{ url_for('submissions.view_submission', sub_id=r['id']) }}">Xem / Chấm</a></td>
          </tr>
        {% else %}
          <tr><td colspan="6">Không có kết quả.</td></tr>
        {% endfor %}
      </table>
    </div>
    """
    return render_page(body, q=q, raw_q=raw_q, results=results)


@bp.route("/export/csv")
def export_csv():
    """Xuất danh sách bài nộp và điểm ra tệp CSV."""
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
        writer.writerow(  # V14
            [
                passthrough_csv_cell(r["id"]),
                passthrough_csv_cell(r["username"]),
                passthrough_csv_cell(r["title"]),
                passthrough_csv_cell(r["filename"]),
                passthrough_csv_cell(r["note"]),
                passthrough_csv_cell(r["score"]),
                passthrough_csv_cell(r["comment"]),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=submissions.csv"},
    )
