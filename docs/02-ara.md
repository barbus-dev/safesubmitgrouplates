# Biên bản Phân tích Rủi ro Kiến trúc (ARA) — SafeSubmit (Lab 2)

Biên bản này thực hiện 3 phân tích rủi ro kiến trúc (Architectural Risk Analysis) đối với thiết kế `SafeSubmit` sau khi tái cấu trúc từ `safesubmit_v0.py` sang cấu trúc module `app/`.

---

## 1. Phân tích Khả năng Chống tấn công (Attack Resistance)

Bảng dưới đây đánh giá các mối đe dọa **STRIDE hạng Cao** đối với kiến trúc hiện tại (lưu ý: ở Lab 2 mới tách module, chưa vá lỗ hổng v0):

| Mã mối đe dọa | Mối đe dọa STRIDE hạng cao | Thiết kế hiện tại có chặn được không? | Lớp chịu trách nhiệm / Khoảng trống hiện tại | Kế hoạch xử lý & Xác minh |
|---------------|-----------------------------|---------------------------------------|-----------------------------------------------|---------------------------|
| **AR-01** | Vượt xác thực & trích xuất dữ liệu qua SQL Injection (`V01`) | **Chưa chặn** | `app/auth.py` (`/login`) và `app/grading.py` (`/submissions/search`) đang nối chuỗi SQL trực tiếp thay vì đi qua hàm truy vấn tham số hóa trong `app/db.py`. | Chuyển toàn bộ truy vấn sang tham số hóa `?` qua `app/db.py` (Lab 3) và kiểm soát bằng SAST (Lab 8). |
| **AR-02** | Đánh cắp tài khoản / giả mạo phiên do MD5 không muối & `SECRET_KEY` cố định (`V03`, `V11`) | **Chưa chặn** | `app/db.py` (`hash_password`) dùng MD5 không muối; `app/config.py` dùng `SECRET_KEY` tĩnh và tắt `SESSION_COOKIE_HTTPONLY`. | Thay bằng `generate_password_hash`/`check_password_hash` (PBKDF2/Argon2), nạp `SECRET_KEY` từ biến môi trường, bật `HttpOnly` và `SameSite='Lax'` (Lab 3). |
| **AR-03** | Sinh viên xem/tải bài nộp của người khác qua IDOR (`V05`) | **Chưa chặn** | `app/submissions.py` (`/submissions/<id>`, `/download`) mới kiểm tra đã đăng nhập (`_is_logged_in()`), chưa có lớp kiểm tra quyền sở hữu (`student_id == session['user_id']`) hay decorator phân quyền tập trung. | Bổ sung decorator kiểm tra quyền thống nhất và xác minh chủ sở hữu trước khi trả dữ liệu (Lab 3). |
| **AR-04** | Ghi đè/đọc tệp ngoài thư mục `uploads/` qua Path Traversal & TOCTOU (`V04`, `V07`) | **Chưa chặn** | `app/submissions.py` gọi `passthrough_filename()` trong `app/validators.py`, ghép thẳng tên tệp từ client và kiểm tra `os.path.exists` trước khi lưu. Đã tách được `uploads/` khỏi `app/` (ADR-004). | Sinh tên tệp ngẫu nhiên (UUID), lọc phần mở rộng allowlist, xác minh `Path.resolve()` thuộc `uploads/`, ghi nguyên tử (Lab 3). |
| **AR-05** | Thực thi mã phía trình duyệt qua XSS (`V02`) & phía server qua `str.format()` (`V16`) | **Chưa chặn** | `app/submissions.py` và `app/grading.py` bọc `Markup()` vào `note`, `comment`, `q`; `app/validators.py` gọi `template_body.format(...)` trực tiếp. | Bỏ `Markup()` trên dữ liệu người dùng để Jinja2 autoescape; thay `str.format()` bằng chuỗi thay thế an toàn hoặc template cố định (Lab 3–4). |
| **AR-06** | Giả mạo yêu cầu chấm điểm CSRF (`V06`) & sửa điểm ngoài miền (`V09`) | **Chưa chặn** | `app/grading.py` không xác thực CSRF token ở các route POST; `passthrough_score()` chưa kiểm tra `0 <= score <= max_score`. | Áp dụng CSRF token cho mọi POST form và kiểm tra miền giá trị điểm trong `app/validators.py` (Lab 3–4). |
| **AR-07** | Thực thi mã từ xa qua khôi phục sao lưu `pickle.loads` (`V08`) | **Chưa chặn** | `app/admin.py` (`/backup/import`) giải tuần tự hóa dữ liệu nhị phân do người dùng tải lên bằng `pickle.loads`. | Loại bỏ hoàn toàn `pickle`, chuyển sang định dạng JSON kèm kiểm tra schema và xác nhận hai lớp (Lab 4). |

---

## 2. Phân tích Độ mơ hồ Thiết kế (Ambiguity Analysis)

Các điểm trong yêu cầu hoặc thiết kế hiện tại có thể dẫn tới hiểu khác nhau giữa các thành viên khi triển khai:

1. **Phạm vi quyền của vai trò `teacher`**:
   - *Mơ hồ*: Hiện tại mọi tài khoản `teacher` đều xem, tìm kiếm, chấm điểm và xuất CSV cho *tất cả* bài tập và bài nộp trên hệ thống. Nếu mở rộng cho nhiều lớp/học phần, câu hỏi "giảng viên chỉ được chấm bài lớp mình dạy" chưa được mô hình hóa.
   - *Đề xuất làm rõ*: Nếu áp dụng phân chia theo lớp học, cần bổ sung bảng `courses` và bảng quan hệ `teaches(teacher_id, course_id)`, `enrollments(student_id, course_id)` trong `app/db.py` và kiểm tra ràng buộc này ở tầng phân quyền (ghi nhận thành rủi ro `R06`).
2. **Quyền tự đăng ký vai trò tại `/register`**:
   - *Mơ hồ*: Phiên bản v0 cho phép người dùng tự chọn `role=teacher` ngay tại biểu mẫu đăng ký công khai. Chưa rõ giảng viên là do người dùng tự đăng ký hay bắt buộc do `admin` cấp.
   - *Đề xuất làm rõ*: Quy ước tường minh ở Lab 3 rằng `/register` công khai chỉ tạo tài khoản `student`; tài khoản `teacher` do `admin` tạo hoặc nâng cấp qua `/admin/users`.
3. **Cách tính giới hạn 3 lần nộp và xử lý trùng tên tệp**:
   - *Mơ hồ*: Hiện giới hạn 3 lần tính theo `COUNT(*)` trên `(assignment_id, student_id)`, nhưng khi sinh viên nộp tệp trùng tên, bản cũ trên đĩa bị xóa/ghi đè khiến các bản ghi submission trước đó trỏ tới cùng một tệp mới nhất.
   - *Đề xuất làm rõ*: Lưu mỗi lần nộp với một tên tệp duy nhất do máy chủ sinh (UUID) và lưu tên gốc chỉ để hiển thị/tải xuống, đảm bảo 3 lần nộp giữ độc lập 3 phiên bản bài làm.
4. **Hành vi khi nhập sao lưu (`import_backup`) và thông báo lỗi**:
   - *Mơ hồ*: Chưa rõ `import_backup` là thêm nối tiếp (append) hay ghi đè dữ liệu hiện có, và lỗi đầu vào (ví dụ nhập điểm không phải số) nên trả HTTP `400` hay redirect kèm flash message.
   - *Đề xuất làm rõ*: Chuẩn hóa ở Lab 4: chỉ chấp nhận JSON đúng schema ở chế độ append có kiểm tra trùng lặp, và thống nhất trả HTTP `400` / flash thông báo thân thiện không lộ chi tiết nội bộ.

---

## 3. Phân tích Điểm yếu Thành phần Bên thứ ba (Third-Party Weakness)

Kiểm tra các gói cốt lõi trong môi trường `.venv` (Python `3.11.9`) và kết quả chạy `pip-audit` lưu tại [evidence/lab2/pip_audit.txt](file:///c:/phenikaa-IT/year3ki2/laptrinhantoan/safesubmit/evidence/lab2/pip_audit.txt):

### Phiên bản các thư viện web cốt lõi đang dùng
- **Flask**: `3.1.3`
- **Werkzeug**: `3.1.9`
- **Jinja2**: `3.1.6`

### Kết quả kiểm tra bằng `pip-audit`
1. **Kiểm tra theo `requirements.txt`** (`pip-audit -r requirements.txt`):
   - Kết quả: **`No known vulnerabilities found`** (Flask `3.1.3`, Werkzeug `3.1.9`, Jinja2 `3.1.6` và toàn bộ các gói phụ thuộc trực tiếp của ứng dụng không có CVE nào đã biết tại thời điểm quét).
2. **Kiểm tra toàn bộ môi trường `.venv`** (`pip-audit`):
   - Phát hiện **21 lỗ hổng đã biết trên 2 gói công cụ đóng gói cơ sở** được cài sẵn khi tạo môi trường ảo Python `3.11.9`:
     - `pip` (`24.0`): `PYSEC-2026-1795`, `PYSEC-2026-1796`, `PYSEC-2026-196`, `PYSEC-2026-2875`, `PYSEC-2026-2876`, `PYSEC-2026-3721` (khắc phục từ bản `26.2.0` trở lên).
     - `setuptools` (`65.5.0`): `PYSEC-2022-43012`, `PYSEC-2025-49`, `PYSEC-2026-1918`, `PYSEC-2026-3447`, `GHSA-xmj3-9gf7-h52w` (khắc phục từ bản `84.1.0` trở lên).
   - **Đánh giá tác động & Quyết định**: Hai gói `pip` và `setuptools` không được nạp vào runtime phục vụ HTTP của `SafeSubmit`, nên không ảnh hưởng trực tiếp đến luồng xử lý request của ứng dụng; tuy nhiên cần bổ sung bước nâng cấp công cụ nền (`python -m pip install --upgrade pip setuptools`) trong môi trường build/CI để giữ sạch chuỗi cung ứng phát triển.
