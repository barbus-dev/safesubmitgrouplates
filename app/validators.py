"""Module kiểm tra và làm sạch dữ liệu đầu vào (điểm số, tên tệp, thông báo, CSV).

Ghi chú Lab 2: Tách sẵn điểm nối cho tầng validation nhưng giữ nguyên hành vi baseline v0
để hoàn thành bước tái cấu trúc trước khi vá lỗi ở các lab sau.
"""

from __future__ import annotations


def passthrough_filename(raw_filename: str) -> str:
    """Giữ nguyên tên tệp từ client ở bản baseline v0 (sẽ chuẩn hóa ở Lab 3)."""
    return raw_filename  # V04  # V13


def passthrough_score(raw_score: str | float) -> float:
    """Chuyển đổi điểm ở bản baseline v0 chưa kiểm tra miền giá trị (sẽ siết ở Lab 4)."""
    return float(raw_score)  # V09


def passthrough_csv_cell(value: object) -> object:
    """Trả nguyên giá trị ô CSV ở bản baseline v0 (sẽ chống CSV Injection ở Lab 4)."""
    return value  # V14


def render_announcement_body(template_body: str, user: str, title: str) -> str:
    """Render chuỗi mẫu thông báo ở bản baseline v0 (sẽ thay thế định dạng an toàn sau)."""
    return template_body.format(user=user, title=title)  # V16
