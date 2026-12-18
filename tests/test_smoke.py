"""Smoke tests cho SafeSubmit v0 (đơn tệp và gói app/ sau tái cấu trúc Lab 2)."""

import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import safesubmit_v0
from app import create_app
from app.db import init_db as app_init_db


@pytest.fixture(params=["v0", "app"])
def client(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Tạo Flask test client cho cả safesubmit_v0 và app.create_app() với SS_DB cô lập."""
    db_file = tmp_path / f"test_{request.param}.db"
    upload_dir = tmp_path / f"uploads_{request.param}"
    monkeypatch.setenv("SS_DB", str(db_file))
    monkeypatch.setenv("SS_UPLOAD_DIR", str(upload_dir))

    if request.param == "v0":
        safesubmit_v0.app.config["TESTING"] = True
        safesubmit_v0.init_db()
        return safesubmit_v0.app.test_client()

    flask_app = create_app({"TESTING": True})
    with flask_app.app_context():
        app_init_db()
    return flask_app.test_client()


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


def test_refactored_app_core_routes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Kiểm tra các route chính của app/ sau tái cấu trúc hoạt động như baseline v0."""
    monkeypatch.setenv("SS_DB", str(tmp_path / "core.db"))
    monkeypatch.setenv("SS_UPLOAD_DIR", str(tmp_path / "uploads"))
    flask_app = create_app({"TESTING": True})
    client = flask_app.test_client()

    # Đăng nhập bằng tài khoản teacher mẫu
    resp = client.post(
        "/login",
        data={"username": "teacher", "password": "teacher123"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "teacher" in resp.get_data(as_text=True)

    # Tạo bài tập và thông báo
    resp = client.post(
        "/assignments/create",
        data={"title": "Lab 2", "description": "DFD", "max_score": "10"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "Lab 2" in resp.get_data(as_text=True)

    resp = client.post(
        "/announcements/create",
        data={"title": "Thong bao", "template_body": "GV {user} dang {title}"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "GV teacher dang Thong bao" in resp.get_data(as_text=True)

    # Tìm kiếm, xuất CSV, trang sao lưu
    assert client.get("/submissions/search?q=Lab").status_code == 200
    assert client.get("/export/csv").status_code == 200
    assert client.get("/backup").status_code == 200

    # Đăng xuất, đăng ký student, nộp bài và chấm điểm
    client.get("/logout", follow_redirects=True)
    client.post(
        "/register",
        data={"username": "sv1", "password": "pw1", "role": "student"},
        follow_redirects=True,
    )
    client.post("/login", data={"username": "sv1", "password": "pw1"}, follow_redirects=True)

    submit_resp = client.post(
        "/assignments/1/submit",
        data={"file": (io.BytesIO(b"hello"), "baitap.txt"), "note": "nop lan 1"},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert submit_resp.status_code == 200
    assert "baitap.txt" in submit_resp.get_data(as_text=True)
    assert client.get("/submissions/1").status_code == 200

    # Admin routes
    client.get("/logout", follow_redirects=True)
    client.post("/login", data={"username": "admin", "password": "admin123"}, follow_redirects=True)
    assert client.get("/admin/users").status_code == 200
    assert client.get("/admin/audit").status_code == 200
