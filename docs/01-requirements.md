# Tài liệu Yêu cầu & Phân tích Bảo mật — SafeSubmit (Lab 1)

## 1. Giới thiệu hệ thống
**SafeSubmit** là hệ thống nộp bài và chấm điểm trực tuyến dành cho môi trường học tập cục bộ, phục vụ 3 vai trò:
- **Sinh viên (`student`)**: Xem thông báo, xem bài tập, nộp tệp + ghi chú (tối đa 3 lần/bài tập), xem và tải lại bài đã nộp.
- **Giảng viên (`teacher`)**: Tạo bài tập, tạo thông báo, tìm kiếm bài nộp, chấm điểm & nhận xét, xuất bảng điểm CSV, sao lưu/khôi phục dữ liệu.
- **Quản trị (`admin`)**: Quản lý tài khoản người dùng (vai trò, trạng thái), xem nhật ký kiểm tra (audit log).

---

## 2. Bảng tài sản & Phân loại CIA

| Mã | Tài sản | Mô tả | C (Bảo mật) | I (Toàn vẹn) | A (Sẵn sàng) |
|----|---------|-------|-------------|--------------|--------------|
| A01 | Thông tin xác thực & phiên | Mật khẩu, khóa bí mật `SECRET_KEY`, cookie phiên | Cao | Cao | Trung bình |
| A02 | Cơ sở dữ liệu điểm & bài nộp | Bảng `users`, `assignments`, `submissions` trong SQLite | Cao | Cao | Cao |
| A03 | Tệp bài nộp của sinh viên | Các tệp đính kèm được lưu trữ trên đĩa | Trung bình | Cao | Trung bình |
| A04 | Nhật ký kiểm tra (`audit_logs`) | Lịch sử hành động quan trọng của người dùng | Trung bình | Cao | Trung bình |
| A05 | Cấu hình & dữ liệu sao lưu | Tệp cấu hình môi trường, tệp sao lưu hệ thống | Cao | Cao | Trung bình |

---

## 3. Tác nhân đe dọa (Threat Actors)

| Mã | Tác nhân | Động cơ | Năng lực kỹ thuật |
|----|----------|---------|-------------------|
| T01 | Sinh viên gian lận / tò mò | Xem bài bạn khác, sửa điểm, vượt giới hạn 3 lần nộp | Cơ bản – Trung bình |
| T02 | Người dùng ẩn danh / bên ngoài | Chiếm quyền tài khoản, đọc trộm dữ liệu, gây gián đoạn dịch vụ | Trung bình – Cao |
| T03 | Tài khoản nội bộ bị lộ phiên | Lạm dụng quyền giảng viên/admin qua phiên hoặc CSRF | Trung bình |
| T04 | Người dùng vô ý (vận hành/chấm bài) | Nhập sai miền giá trị điểm, mở tệp CSV chứa công thức nguy hiểm | Thấp |

---

## 4. Bề mặt tiếp xúc (Attack Surface)

- **Biểu mẫu xác thực**: Đăng ký (`/register`), đăng nhập (`/login`), cookie phiên.
- **Truy vấn & tìm kiếm**: Tham số tìm kiếm bài nộp (`/submissions/search`).
- **Tải lên & tải xuống tệp**: Upload bài nộp (`/assignments/<id>/submit`), tải tệp (`/submissions/<id>/download`).
- **Quản lý bài nộp & chấm điểm**: Xem chi tiết theo ID (`/submissions/<id>`), POST chấm điểm (`/submissions/<id>/grade`).
- **Xuất / Nhập dữ liệu**: Xuất CSV (`/export/csv`), nhập tệp sao lưu (`/backup/import`).
- **Thông báo & Hiển thị HTML**: Ghi chú bài nộp, nhận xét của giảng viên, mẫu thông báo.
- **Cấu hình chạy ứng dụng**: Chế độ debug, khóa phiên, giới hạn dung lượng upload.

---

## 5. Danh sách Yêu cầu Bảo mật (SR01 – SR07)

| Mã | Yêu cầu bảo mật | Ánh xạ lỗ hổng baseline | Mục tiêu Lab |
|----|-----------------|-------------------------|--------------|
| **SR01** | **Xác thực & Quản lý phiên an toàn**: Băm mật khẩu bằng thuật toán chậm có muối (như PBKDF2/Argon2/bcrypt), `SECRET_KEY` ngẫu nhiên mạnh, đặt đủ cờ bảo vệ cookie (`HttpOnly`, `SameSite`, `Secure` khi HTTPS). | V03, V11 | Lab 2 |
| **SR02** | **Truy vấn CSDL an toàn**: Toàn bộ truy vấn SQL phải dùng tham số hóa (parameterized queries), không nối chuỗi từ đầu vào người dùng. | V01 | Lab 2 |
| **SR03** | **Mã hóa đầu ra & Chống thực thi mã phía client/server**: Escaping đầy đủ nội dung người dùng nhập khi render HTML; không dùng `str.format()` trực tiếp với chuỗi mẫu do người dùng cung cấp. | V02, V16 | Lab 2–3 |
| **SR04** | **Kiểm soát tệp tải lên/tải xuống an toàn**: Chuẩn hóa và giới hạn tên tệp trong thư mục đích, kiểm tra phần mở rộng hợp lệ, đặt `MAX_CONTENT_LENGTH`, tránh TOCTOU khi ghi tệp. | V04, V07, V13 | Lab 3 |
| **SR05** | **Phân quyền & Chống giả mạo yêu cầu**: Kiểm tra quyền sở hữu/vai trò trên từng tài nguyên theo ID (anti-IDOR), áp dụng CSRF token cho mọi thao tác thay đổi trạng thái. | V05, V06 | Lab 3 |
| **SR06** | **Kiểm tra đầu vào, miền giá trị & Xuất/Nhập dữ liệu an toàn**: Xác thực điểm số trong `[0, max_score]`, thay thế `pickle` bằng định dạng dữ liệu an toàn (JSON + schema), vô hiệu hóa công thức khi xuất CSV. | V08, V09, V14 | Lab 4 |
| **SR07** | **Toàn vẹn giao dịch & Cấu hình vận hành an toàn**: Dùng giao dịch/khóa nguyên tử cho giới hạn 3 lần nộp, tắt `debug=True` ở môi trường vận hành, ghi audit log đầy đủ. | V10, V12 | Lab 4 |
