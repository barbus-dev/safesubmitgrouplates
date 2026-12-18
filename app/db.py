"""Module kết nối và khởi tạo cơ sở dữ liệu SQLite (tập trung truy cập CSDL cho SafeSubmit)."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from datetime import UTC, datetime

from flask import current_app, has_app_context

from .config import BASE_DIR


def hash_password(password: str) -> str:
    """Băm mật khẩu bằng MD5 không muối (giữ nguyên baseline v0 ở Lab 2)."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # V03


def get_db_path() -> str:
    """Đọc đường dẫn SQLite từ config ứng dụng hoặc biến môi trường SS_DB."""
    if has_app_context() and current_app.config.get("SS_DB"):
        return str(current_app.config["SS_DB"])
    return os.environ.get("SS_DB", "safesubmit.db")


def get_upload_dir() -> str:
    """Thư mục lưu tệp bài nộp (tách khỏi mã nguồn và tệp tĩnh)."""
    if has_app_context() and current_app.config.get("SS_UPLOAD_DIR"):
        upload_dir = str(current_app.config["SS_UPLOAD_DIR"])
    else:
        upload_dir = os.environ.get("SS_UPLOAD_DIR", os.path.join(BASE_DIR, "uploads"))
    os.makedirs(upload_dir, exist_ok=True)
    return upload_dir


def get_db() -> sqlite3.Connection:
    """Mở kết nối SQLite với row_factory dạng dict."""
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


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
