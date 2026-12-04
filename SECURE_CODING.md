# Chuẩn Lập Trình An Toàn — SafeSubmit (Ánh xạ CERT C sang Python)

Tài liệu này ánh xạ các quy tắc lập trình an toàn nền tảng của **SEI CERT C** sang ngữ cảnh **Python 3.11+ / Flask / SQLite** trong dự án SafeSubmit.

| Quy tắc CERT C | Nguyên lý cốt lõi | Ánh xạ sang Python / SafeSubmit | Lỗ hổng liên quan (v0) |
|----------------|-------------------|----------------------------------|------------------------|
| **STR31-C** *(Guarantee that storage for strings has sufficient space)* | Luôn đảm bảo bộ đệm đủ chỗ cho chuỗi và kiểm soát ranh giới kích thước dữ liệu. | Python quản lý bộ nhớ chuỗi động, nhưng vẫn cần kiểm tra độ dài tối đa cho username, note, comment, filename và cấu hình `MAX_CONTENT_LENGTH` cho HTTP request để chống cạn kiệt bộ nhớ/DoS. | V13 |
| **FIO30-C** *(Exclude user input from format strings)* | Không bao giờ truyền trực tiếp chuỗi đầu vào của người dùng làm format string. | Tuyệt đối không gọi `user_input.format(...)` hoặc `f-string` động từ mẫu do người dùng nhập; tách biệt template cố định khỏi dữ liệu; áp dụng cùng nguyên tắc với truy vấn SQL (parameterized queries) và HTML (autoescape). | V01, V02, V16 |
| **MEM30-C / MEM31-C** *(Do not access freed memory / Free dynamically allocated memory)* | Quản lý vòng đời tài nguyên và đối tượng an toàn, không dùng đối tượng không hợp lệ. | Luôn dùng `with` (context manager) cho kết nối SQLite, con trỏ tệp và luồng I/O để đóng/giải phóng đúng lúc; tránh khôi phục đối tượng tùy ý qua `pickle.loads` từ dữ liệu không tin cậy (dùng JSON + xác thực schema). | V08 |
| **POS35-C / CON43-C** *(Avoid race conditions while checking for existence / Do not allow data races)* | Không kiểm tra rồi mới hành động (TOCTOU); đồng bộ hóa truy cập dữ liệu dùng chung. | Không dùng `if os.path.exists(path): ... write(path)` — hãy dùng tên tệp sinh ngẫu nhiên (UUID) và mở tệp nguyên tử (`os.O_CREAT \| os.O_EXCL` hoặc `tempfile`). Dùng transaction khóa ghi (`BEGIN IMMEDIATE`) khi kiểm tra giới hạn số lần nộp bài. | V07, V12 |
| **INT30-C – INT33-C** *(Integer overflow, signedness, range, division by zero)* | Kiểm tra tràn số, dấu, miền giá trị hợp lệ và chia cho 0 trước khi tính toán. | Python `int` không tràn bit cố định nhưng vẫn cần ép kiểu an toàn (`try/except ValueError`), loại bỏ `NaN`/`Inf` với `float`, kiểm tra chặt miền giá trị (`0 <= score <= max_score`), và kiểm tra mẫu số khác `0` khi thống kê điểm. | V09 |

## Quy tắc bổ sung cho Web/Flask (Lab 2–4)
1. **Xác thực & Phiên**: Không dùng MD5/SHA1 cho mật khẩu; dùng `werkzeug.security.generate_password_hash` hoặc Argon2; lấy `SECRET_KEY` từ biến môi trường.
2. **Đường dẫn tệp**: Không ghép trực tiếp `file.filename` vào `os.path.join`; kiểm tra phần mở rộng theo danh sách cho phép (allowlist) và xác minh `Path.resolve()` nằm trong thư mục upload.
3. **Phân quyền & CSRF**: Mọi route đọc/ghi tài nguyên theo ID phải xác minh vai trò và quyền sở hữu; mọi POST/PUT/DELETE phải kiểm tra CSRF token.
4. **Xuất CSV**: Tiền tố hóa ký tự thoát hoặc dấu nháy đơn với các ô bắt đầu bằng `=`, `+`, `-`, `@`, `\t`, `\r`.
