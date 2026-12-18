"""Cấu hình ứng dụng SafeSubmit (SECRET_KEY, SS_DB, giới hạn upload, cờ cookie bảo mật)."""

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Config:
    """Cấu hình baseline v0 cho SafeSubmit (chưa áp dụng biện pháp khắc phục ở Lab 2)."""

    # V11: SECRET_KEY cố định yếu và cookie phiên thiếu cờ bảo vệ
    SECRET_KEY = "safesubmit-dev-secret-123"  # V11
    SESSION_COOKIE_HTTPONLY = False  # V11
    SESSION_COOKIE_SECURE = False  # V11
    SESSION_COOKIE_SAMESITE = None  # V11

    # V13: Không cấu hình giới hạn dung lượng upload (MAX_CONTENT_LENGTH)
    MAX_CONTENT_LENGTH = None  # V13
