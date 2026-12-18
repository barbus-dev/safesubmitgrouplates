"""Thành phần giao diện HTML dùng chung cho các blueprint của SafeSubmit."""

from flask import render_template_string
from markupsafe import Markup

BASE_HTML = """
<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>SafeSubmit</title>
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
    <strong>SafeSubmit</strong> |
    {% if session.get('user_id') %}
      <span>Xin chào: <b>{{ session.get('username') }}</b> ({{ session.get('role') }})</span> |
      <a href="{{ url_for('submissions.index') }}">Trang chủ</a>
      {% if session.get('role') in ('teacher', 'admin') %}
        <a href="{{ url_for('grading.search_submissions') }}">Tìm & Chấm bài</a>
        <a href="{{ url_for('grading.export_csv') }}">Xuất CSV</a>
        <a href="{{ url_for('admin.backup_page') }}">Sao lưu</a>
      {% endif %}
      {% if session.get('role') == 'admin' %}
        <a href="{{ url_for('admin.admin_users') }}">Người dùng</a>
        <a href="{{ url_for('admin.admin_audit') }}">Audit Log</a>
      {% endif %}
      <a href="{{ url_for('auth.logout') }}">Đăng xuất</a>
    {% else %}
      <a href="{{ url_for('auth.login') }}">Đăng nhập</a>
      <a href="{{ url_for('auth.register') }}">Đăng ký</a>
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
