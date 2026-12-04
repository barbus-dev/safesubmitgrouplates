"""Gói ứng dụng SafeSubmit theo mô hình Flask Application Factory."""

from flask import Flask


def create_app(config: dict | None = None) -> Flask:
    """Khởi tạo Flask app, nạp cấu hình và đăng ký các blueprint."""
    app = Flask(__name__)
    app.config.from_object("app.config.Config")
    if config:
        app.config.update(config)

    from . import admin, auth, grading, submissions

    for bp in (auth.bp, submissions.bp, grading.bp, admin.bp):
        app.register_blueprint(bp)

    return app
