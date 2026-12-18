"""Module xác thực và quản lý phiên đăng nhập (đăng ký, đăng nhập, đăng xuất)."""

import sqlite3
from datetime import UTC, datetime

from flask import Blueprint, flash, redirect, request, session, url_for

from .db import ensure_db, get_db, hash_password, log_audit
from .ui import render_page

bp = Blueprint("auth", __name__)


@bp.route("/register", methods=["GET", "POST"])
def register():
    """Đăng ký tài khoản mới (giữ nguyên hành vi baseline v0)."""
    ensure_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "student").strip() or "student"
        if role not in ("student", "teacher"):
            role = "student"

        if not username or not password:
            flash("Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.")
            return redirect(url_for("auth.register"))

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
            return redirect(url_for("auth.login"))
        except sqlite3.IntegrityError:
            flash("Tên đăng nhập đã tồn tại.")
            return redirect(url_for("auth.register"))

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


@bp.route("/login", methods=["GET", "POST"])
def login():
    """Đăng nhập người dùng (giữ nguyên baseline v0)."""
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
                return redirect(url_for("submissions.index"))

            log_audit(conn, username, "login", "failed")
            conn.commit()

        flash("Sai tên đăng nhập, mật khẩu hoặc tài khoản đã bị khóa.")
        return redirect(url_for("auth.login"))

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


@bp.route("/logout")
def logout():
    """Đăng xuất và xóa phiên làm việc."""
    ensure_db()
    username = session.get("username")
    if username:
        with get_db() as conn:
            log_audit(conn, username, "logout", "")
            conn.commit()
    session.clear()
    return redirect(url_for("auth.login"))
