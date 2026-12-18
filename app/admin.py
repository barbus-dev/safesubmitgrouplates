"""Module quản trị hệ thống (quản lý người dùng, nhật ký audit, sao lưu/khôi phục)."""

import pickle
from datetime import UTC, datetime

from flask import Blueprint, Response, flash, redirect, request, session, url_for

from .db import ensure_db, get_db, log_audit
from .ui import render_page

bp = Blueprint("admin", __name__)


@bp.route("/backup", methods=["GET"])
def backup_page():
    """Trang sao lưu và khôi phục dữ liệu thông báo."""
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    body = """
    <div class="card">
      <h2>Sao lưu & Khôi phục dữ liệu</h2>
      <p><a href="{{ url_for('admin.export_backup') }}">Tải tệp sao lưu (.pkl)</a></p>
      <hr>
      <form method="post" action="{{ url_for('admin.import_backup') }}" enctype="multipart/form-data">
        <label>Chọn tệp sao lưu (.pkl)</label>
        <input type="file" name="backup_file" required>
        <button type="submit">Nhập sao lưu</button>
      </form>
    </div>
    """
    return render_page(body)


@bp.route("/backup/export", methods=["GET"])
def export_backup():
    """Xuất tệp sao lưu định dạng pickle."""
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    with get_db() as conn:
        announcements = [
            dict(r)
            for r in conn.execute(
                "SELECT title, rendered_body, created_by, created_at FROM announcements"
            ).fetchall()
        ]
    payload = pickle.dumps({"announcements": announcements})
    return Response(
        payload,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": "attachment; filename=safesubmit_backup.pkl"},
    )


@bp.route("/backup/import", methods=["POST"])
def import_backup():
    """Nhập tệp sao lưu vào CSDL (giữ nguyên baseline v0)."""
    ensure_db()
    if session.get("role") not in ("teacher", "admin"):
        return Response("Forbidden", status=403)

    backup_file = request.files.get("backup_file")
    if not backup_file:
        flash("Thiếu tệp sao lưu.")
        return redirect(url_for("admin.backup_page"))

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
    return redirect(url_for("admin.backup_page"))


@bp.route("/admin/users")
def admin_users():
    """Quản lý danh sách tài khoản người dùng."""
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
              <form method="post" action="{{ url_for('admin.admin_update_user', user_id=u['id']) }}" style="display:flex; gap:6px;">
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


@bp.route("/admin/users/<int:user_id>/update", methods=["POST"])
def admin_update_user(user_id: int):
    """Cập nhật vai trò hoặc trạng thái hoạt động của người dùng."""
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
        log_audit(
            conn,
            session["username"],
            "admin_update_user",
            f"user_id={user_id}, role={role}, active={active}",
        )
        conn.commit()

    flash("Đã cập nhật người dùng.")
    return redirect(url_for("admin.admin_users"))


@bp.route("/admin/audit")
def admin_audit():
    """Xem nhật ký kiểm tra (Audit Log)."""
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
