"""Smoke tests cho SafeSubmit v0: kiểm tra luồng đăng ký và đăng nhập thành công."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import safesubmit_v0


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Tạo Flask test client dùng cơ sở dữ liệu tạm cô lập theo SS_DB."""
    db_file = tmp_path / "test_safesubmit.db"
    upload_dir = tmp_path / "uploads"
    monkeypatch.setenv("SS_DB", str(db_file))
    monkeypatch.setenv("SS_UPLOAD_DIR", str(upload_dir))
    safesubmit_v0.app.config["TESTING"] = True
    safesubmit_v0.init_db()
    return safesubmit_v0.app.test_client()


def test_register_and_login_success(client) -> None:
    """Kiểm tra người dùng mới đăng ký và đăng nhập thành công vào hệ thống."""
    reg_page = client.get("/register")
    assert reg_page.status_code == 200

    reg_resp = client.post(
        "/register",
        data={
            "username": "student_smoke",
            "password": "StrongEnoughPassword123",
            "role": "student",
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200

    login_page = client.get("/login")
    assert login_page.status_code == 200

    login_resp = client.post(
        "/login",
        data={
            "username": "student_smoke",
            "password": "StrongEnoughPassword123",
        },
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    html = login_resp.get_data(as_text=True)
    assert "student_smoke" in html
    assert "Bảng điều khiển" in html
