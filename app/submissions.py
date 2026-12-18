"""Module nộp bài, xem bài tập và tải tệp (giữ nguyên hành vi baseline v0 ở Lab 2)."""

import os
from datetime import UTC, datetime

from flask import (
    Blueprint,
    Response,
    flash,
    redirect,
    request,
    send_file,
    session,
    url_for,
)
from markupsafe import Markup

from .db import ensure_db, get_db, get_upload_dir, log_audit
from .ui import render_page
from .validators import passthrough_filename

bp = Blueprint("submissions", __name__)


def _is_logged_in() -> bool:
    return "user_id" in session


@bp.route("/")
def index():
    """Trang chủ bảng điều khiển theo vai trò."""
    ensure_db()
    if not _is_logged_in():
        return redirect(url_for("auth.login"))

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
    rendered_subs = [
        {
            "id": sub["id"],
            "assignment_title": sub["assignment_title"],
            "filename": sub["filename"],
            "note": Markup(sub["note"]),  # V02
            "score": sub["score"],
            "comment": Markup(sub["comment"]),  # V02
            "submitted_at": sub["submitted_at"],
        }
        for sub in my_submissions
    ]

    body = """
    <h2>Bảng điều khiển</h2>
    {% if session.get('role') in ('teacher', 'admin') %}
      <div class="card">
        <h3>Tạo bài tập mới</h3>
        <form method="post" action="{{ url_for('grading.create_assignment') }}">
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
        <form method="post" action="{{ url_for('grading.create_announcement') }}">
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
          — <a href="{{ url_for('submissions.view_assignment', assignment_id=a['id']) }}">Xem & Nộp bài</a>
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
            <td><a href="{{ url_for('submissions.view_submission', sub_id=s['id']) }}">Xem</a></td>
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


@bp.route("/assignments/<int:assignment_id>")
def view_assignment(assignment_id: int):
    """Xem chi tiết bài tập và số lần đã nộp."""
    ensure_db()
    if not _is_logged_in():
        return redirect(url_for("auth.login"))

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
      <form method="post" action="{{ url_for('submissions.submit_assignment', assignment_id=assignment['id']) }}" enctype="multipart/form-data">
        <label>Tệp bài nộp</label>
        <input type="file" name="file" required>
        <label>Ghi chú</label>
        <textarea name="note" rows="2"></textarea>
        <button type="submit">Nộp bài</button>
      </form>
    </div>
    """
    return render_page(body, assignment=assignment, subs=subs)


@bp.route("/assignments/<int:assignment_id>/submit", methods=["POST"])
def submit_assignment(assignment_id: int):
    """Nộp tệp bài làm và ghi chú (giữ nguyên hành vi baseline v0)."""
    ensure_db()
    if not _is_logged_in():
        return redirect(url_for("auth.login"))

    uploaded_file = request.files.get("file")
    note = request.form.get("note", "")

    if not uploaded_file or not uploaded_file.filename:
        flash("Vui lòng chọn tệp để nộp.")
        return redirect(url_for("submissions.view_assignment", assignment_id=assignment_id))

    with get_db() as conn:
        # V12: Race condition — kiểm tra COUNT(*) tách biệt với INSERT không có lock giao dịch
        count = conn.execute(  # V12
            "SELECT COUNT(*) FROM submissions WHERE assignment_id = ? AND student_id = ?",
            (assignment_id, session["user_id"]),
        ).fetchone()[0]
        if count >= 3:
            flash("Đã vượt quá giới hạn tối đa 3 lần nộp bài.")
            return redirect(url_for("submissions.view_assignment", assignment_id=assignment_id))

        # V04: Dùng nguyên tên file từ client không làm sạch (Path Traversal)
        # V13: Không kiểm tra phần mở rộng / định dạng tệp được phép
        filename = passthrough_filename(uploaded_file.filename)  # V04  # V13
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
    return redirect(url_for("submissions.index"))


@bp.route("/submissions/<int:sub_id>")
def view_submission(sub_id: int):
    """Xem chi tiết bài nộp theo ID (giữ nguyên baseline v0)."""
    ensure_db()
    if not _is_logged_in():
        return redirect(url_for("auth.login"))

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
      <p>Tệp: <a href="{{ url_for('submissions.download_submission', sub_id=sub['id']) }}">{{ sub['filename'] }}</a></p>
      <p>Ghi chú: {{ raw_note }}</p>
      <p>Điểm: <b>{{ sub['score'] if sub['score'] is not none else 'Chưa chấm' }}</b> / {{ sub['max_score'] }}</p>
      <p>Nhận xét: {{ raw_comment }}</p>

      {% if session.get('role') in ('teacher', 'admin') %}
      <hr>
      <h3>Chấm điểm</h3>
      <form method="post" action="{{ url_for('grading.grade_submission', sub_id=sub['id']) }}"> <!-- V06 -->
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


@bp.route("/submissions/<int:sub_id>/download")
def download_submission(sub_id: int):
    """Tải tệp bài nộp theo ID (giữ nguyên baseline v0)."""
    ensure_db()
    if not _is_logged_in():
        return redirect(url_for("auth.login"))

    with get_db() as conn:
        sub = conn.execute("SELECT * FROM submissions WHERE id = ?", (sub_id,)).fetchone()  # V05
    if not sub:
        return Response("Not found", status=404)

    # V04: Path Traversal khi ghép trực tiếp tên tệp lưu từ client để tải xuống
    filepath = os.path.join(get_upload_dir(), sub["filename"])  # V04
    return send_file(filepath, as_attachment=True)  # V04
