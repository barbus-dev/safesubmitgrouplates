# Tài liệu Thiết kế An toàn & Mô hình hóa Mối đe dọa — SafeSubmit (Lab 2)

> **Phạm vi Lab 2**: Loại bỏ *flaw* (lỗi thiết kế/kiến trúc) ở mức cấu trúc module, ranh giới tin cậy và mô hình đe dọa trước khi khắc phục các *bug* cài đặt chi tiết ở Lab 3–8.

---

## 1. Áp dụng 7 nguyên tắc thiết kế Saltzer–Schroeder

| # | Nguyên tắc | Quyết định thiết kế cho SafeSubmit |
|---|------------|-------------------------------------|
| 1 | **Fail-safe defaults** *(Mặc định an toàn khi lỗi)* | Mọi endpoint mới mặc định yêu cầu đăng nhập và kiểm tra vai trò tường minh; từ Lab 3+, nếu thiếu cấu hình bắt buộc (`SECRET_KEY` trong môi trường chạy) ứng dụng từ chối khởi động thay vì dùng khóa mặc định yếu. |
| 2 | **Complete mediation** *(Kiểm tra quyền đầy đủ)* | Tập trung cơ chế decorator kiểm tra đăng nhập/vai trò/quyền sở hữu cho mọi route tại một điểm; không lưu hay tin cậy kết quả phân quyền phía client/cookie. |
| 3 | **Least privilege** *(Đặc quyền tối thiểu)* | Tài khoản chạy ứng dụng chỉ có quyền ghi trong thư mục dữ liệu (`SS_DB`, `uploads/`); luồng chỉ đọc dữ liệu dùng truy vấn/kết nối chỉ đọc khi có thể; sinh viên chỉ truy cập được bài nộp của chính mình. |
| 4 | **Economy of mechanism** *(Cơ chế đơn giản, gọn nhẹ)* | Tách mã nguồn theo trách nhiệm đơn nhiệm trong `app/` (`config`, `db`, `auth`, `submissions`, `grading`, `admin`, `validators`); không tự viết thuật toán mật mã hay bộ phân tích định dạng tệp. |
| 5 | **Least common mechanism** *(Hạn chế dùng chung tài nguyên)* | Tách biệt thư mục lưu tệp tải lên (`uploads/`) khỏi thư mục mã nguồn (`app/`) và thư mục tài nguyên tĩnh; tách biệt DB kiểm thử (`SS_DB` tạm) khỏi DB chạy thật. |
| 6 | **Separation of privilege** *(Phân tách đặc quyền)* | Các thao tác tác động diện rộng (nhập sao lưu, quản trị tài khoản, xóa dữ liệu) yêu cầu đúng vai trò (`teacher`/`admin`) kèm xác thực CSRF và xác nhận hai bước (hoặc xác nhận lại hành động). |
| 7 | **Psychological acceptability** *(Tính khả dụng an toàn)* | Hiển thị thông báo lỗi rõ ràng, dễ hiểu cho người dùng nhưng không để lộ stack trace, câu lệnh SQL, hay đường dẫn hệ thống nội bộ (`debug=False` ở đường chạy chính). |

---

## 2. Giảm bề mặt tấn công (Attack Surface Reduction) & Danh sách Endpoint

### Biện pháp giảm bề mặt tấn công
1. **Loại bỏ chế độ debug ở đường chạy chính**: Không chạy `debug=True` khi triển khai; tách cấu hình chạy qua `app.config.Config` và `create_app()`.
2. **Đóng các điểm nhập không cần thiết**: Chỉ mở duy nhất cổng HTTP cục bộ `127.0.0.1:5000`; không kích hoạt route gỡ lỗi hay tự động phục vụ tệp trong `uploads/` dưới dạng static file.
3. **Thu hẹp định dạng dữ liệu đầu vào**: Chuẩn bị `app/validators.py` làm điểm kiểm soát tập trung cho tên tệp, kích thước request, miền giá trị điểm số, mẫu thông báo và dữ liệu CSV.
4. **Kiểm soát quyền theo từng endpoint**: Mọi route đều được gán rõ vai trò được phép truy cập dưới đây.

### Bảng danh sách Endpoint và Vai trò truy cập

| Blueprint | Endpoint | HTTP | Vai trò được phép | Quyền sở hữu / Ghi chú thiết kế |
|-----------|----------|------|-------------------|----------------------------------|
| `auth` | `/register` | GET, POST | Công khai | Đăng ký tài khoản (khóa mặc định vai trò nâng cao từ Lab 3+) |
| `auth` | `/login` | GET, POST | Công khai | Xác thực phiên; dự kiến tham số hóa SQL (SR02) |
| `auth` | `/logout` | GET (POST ở Lab sau) | Đã đăng nhập | Xóa session và ghi `audit_logs` |
| `submissions` | `/` | GET | `student`, `teacher`, `admin` | Bảng điều khiển; hiển thị bài nộp của chính sinh viên |
| `submissions` | `/assignments/<id>` | GET | `student`, `teacher`, `admin` | Xem đề bài tập và số lần đã nộp (`<= 3`) |
| `submissions` | `/assignments/<id>/submit` | POST | `student` (hiện tại mọi user đã đăng nhập) | Nộp tệp + ghi chú; cần khóa giao dịch 3 lần & chuẩn hóa tên tệp |
| `submissions` | `/submissions/<sub_id>` | GET | Chủ sở hữu (`student`), `teacher`, `admin` | Cần kiểm tra `student_id == current_user` chống IDOR (V05) |
| `submissions` | `/submissions/<sub_id>/download` | GET | Chủ sở hữu (`student`), `teacher`, `admin` | Cần kiểm tra sở hữu & giới hạn đường dẫn trong `uploads/` (V04, V05) |
| `grading` | `/assignments/create` | POST | `teacher`, `admin` | Tạo bài tập mới; yêu cầu CSRF token |
| `grading` | `/announcements/create` | POST | `teacher`, `admin` | Tạo thông báo; không dùng `str.format()` trực tiếp với mẫu nhập (V16) |
| `grading` | `/submissions/<sub_id>/grade` | POST | `teacher`, `admin` | Chấm điểm & nhận xét; cần CSRF token & kiểm tra `[0, max_score]` (V06, V09) |
| `grading` | `/submissions/search` | GET | `teacher`, `admin` | Tìm bài nộp; cần SQL tham số hóa & escape HTML (V01, V02) |
| `grading` | `/export/csv` | GET | `teacher`, `admin` | Xuất điểm CSV; cần vô hiệu hóa công thức (V14) |
| `admin` | `/backup` | GET | `teacher`, `admin` | Giao diện sao lưu / khôi phục |
| `admin` | `/backup/export` | GET | `teacher`, `admin` | Xuất dữ liệu sao lưu (chuyển sang JSON có schema từ Lab 4) |
| `admin` | `/backup/import` | POST | `teacher`, `admin` | Nhập sao lưu; cần loại bỏ `pickle.loads` (V08) & thêm CSRF |
| `admin` | `/admin/users` | GET | `admin` | Danh sách người dùng |
| `admin` | `/admin/users/<user_id>/update` | POST | `admin` | Đổi vai trò / khóa mở tài khoản; cần CSRF token |
| `admin` | `/admin/audit` | GET | `admin` | Xem nhật ký `audit_logs` |

---

## 3. Sơ đồ luồng dữ liệu mức 0 (DFD) & Ranh giới tin cậy

### Ranh giới tin cậy (Trust Boundaries)
- **TB1 (Internet / Trình duyệt ↔ Ứng dụng Flask)**: Ngăn cách dữ liệu chưa được xác thực/không tin cậy từ người dùng (`Sinh viên`, `Giảng viên`, `Quản trị viên`) với tiến trình xử lý ứng dụng (`P1–P4`). Mọi luồng `F1–F4, F7` đi qua `TB1` đều phải được xác thực, phân quyền và kiểm tra đầu vào.
- **TB2 (Vùng xử lý ứng dụng Flask)**: Các module `auth`, `submissions`, `grading`, `admin` chạy trong cùng tiến trình ứng dụng.
- **TB3 (Ứng dụng Flask ↔ Tầng lưu trữ)**: Ngăn cách tiến trình ứng dụng với kho dữ liệu `D1 (CSDL SQLite)` và `D2 (Thư mục uploads/)` qua luồng `F5, F6, F8`. Đây là nơi bắt buộc áp dụng truy vấn tham số hóa, giao dịch nguyên tử và kiểm soát đường dẫn tệp.

```mermaid
flowchart LR
    SV["Sinh viên (External Entity)"]
    GV["Giảng viên (External Entity)"]
    AD["Quản trị viên (External Entity)"]

    subgraph TB2["TB2: Vùng ứng dụng Flask (app/)"]
        P1["P1: Xác thực & Phiên (auth.py)"]
        P2["P2: Nộp bài & Tải tệp (submissions.py)"]
        P3["P3: Chấm điểm, Tìm kiếm & Xuất (grading.py)"]
        P4["P4: Quản trị & Sao lưu (admin.py)"]
    end

    subgraph TB3["TB3: Tầng lưu trữ dữ liệu"]
        D1[("D1: CSDL SQLite (users, assignments, submissions, audit_logs)")]
        D2[("D2: Thư mục uploads/")]
    end

    SV -->|"F1: Thông tin đăng nhập/đăng ký (qua TB1)"| P1
    SV -->|"F2: Tệp bài nộp, ghi chú, ID tải (qua TB1)"| P2
    GV -->|"F1: Thông tin đăng nhập (qua TB1)"| P1
    GV -->|"F3: Điểm, nhận xét, đề bài, thông báo (qua TB1)"| P3
    GV -->|"F4: Từ khóa tìm kiếm, xuất CSV (qua TB1)"| P3
    GV -->|"F4b: Tệp sao lưu nhập/xuất (qua TB1)"| P4
    AD -->|"F7: Cập nhật vai trò, xem audit log (qua TB1)"| P4

    P1 -->|"F5a: Đọc/ghi users, audit_logs (qua TB3)"| D1
    P2 -->|"F5b: Ghi/đọc submissions, kiểm tra lần nộp (qua TB3)"| D1
    P2 -->|"F6: Lưu/đọc tệp bài nộp (qua TB3)"| D2
    P3 -->|"F5c: Truy vấn, chấm điểm, xuất CSV (qua TB3)"| D1
    P4 -->|"F8: Khôi phục dữ liệu, quản lý user, đọc audit (qua TB3)"| D1
```

---

## 4. Mô hình hóa mối đe dọa bằng STRIDE

Mỗi luồng/phần tử cắt qua ranh giới tin cậy (`TB1`, `TB3`) được phân tích đủ 6 nhóm **S-T-R-I-D-E** kèm mức độ rủi ro và biện pháp giảm thiểu:

| Luồng / Phần tử | Loại | Mối đe dọa cụ thể | Mức độ | Biện pháp giảm thiểu & Lab thực hiện | Liên quan |
|-----------------|------|-------------------|--------|--------------------------------------|-----------|
| **F1 / P1** (Xác thực & Phiên) | **S** (Spoofing) | Giả mạo tài khoản qua SQLi đăng nhập, dò bảng băm MD5 không muối hoặc giả mạo cookie phiên do `SECRET_KEY` cố định | **Cao** | Truy vấn SQL tham số hóa (Lab 2–3), băm mật khẩu PBKDF2/Argon2 có muối, `SECRET_KEY` ngẫu nhiên từ biến môi trường, bật `HttpOnly`/`SameSite` (Lab 3) | V01, V03, V11 |
| **F1 / P1** | **T** (Tampering) | Sửa tham số vai trò khi đăng ký hoặc sửa cookie phiên thiếu cờ bảo vệ | **Cao** | Khóa cứng vai trò mặc định `student` khi tự đăng ký; ký cookie bằng khóa mạnh và cờ `HttpOnly`/`SameSite` (Lab 3) | V11 |
| **F1 / P1** | **R** (Repudiation) | Người dùng chối bỏ hành vi đăng nhập/thay đổi tài khoản khi nhật ký thiếu thông tin ngữ cảnh | **Trung bình** | Ghi `audit_logs` đầy đủ kèm dấu thời gian, hành động, đối tượng tác động (Lab 4) | SR07 |
| **F1 / P1** | **I** (Information disclosure) | Lộ thông tin phiên qua cookie không đặt `HttpOnly`/`Secure` hoặc lộ mật khẩu thô nếu bị rò DB | **Cao** | Băm mật khẩu bằng thuật toán chậm có muối; cấu hình cookie an toàn (Lab 3) | V03, V11 |
| **F1 / P1** | **D** (Denial of service) | Gửi yêu cầu đăng nhập/đăng ký hàng loạt gây quá tải | **Thấp** | Giới hạn tốc độ yêu cầu (rate limit) hoặc khóa tạm sau nhiều lần sai (Lab 4+) | SR01 |
| **F1 / P1** | **E** (Elevation of privilege) | Người dùng tự chọn vai trò `teacher` khi đăng ký hoặc vượt đăng nhập thành `admin` qua SQLi | **Cao** | Loại bỏ lựa chọn vai trò nâng cao ở `/register` công khai; dùng SQL tham số hóa (Lab 3) | V01 |
| **F2 / P2 / D2** (Nộp bài & Tải tệp) | **S** (Spoofing) | Nộp bài mạo danh người dùng khác khi phiên bị đánh cắp do XSS | **Cao** | Tự động thoát HTML (autoescape) cho mọi ghi chú/nhận xét và bảo vệ cookie `HttpOnly` (Lab 3) | V02, V11 |
| **F2 / P2 / D2** | **T** (Tampering) | Giữ nguyên tên tệp từ client dẫn tới ghi đè tệp ngoài `uploads/` (Path Traversal) hoặc lợi dụng TOCTOU khi ghi tệp | **Cao** | Sinh tên tệp ngẫu nhiên phía máy chủ (UUID + phần mở rộng allowlist), xác minh `Path.resolve()` nằm trong `uploads/`, ghi tệp nguyên tử (Lab 3) | V04, V07 |
| **F2 / P2 / D1** | **R** (Repudiation) | Sinh viên nộp vượt 3 lần bằng gửi song song (Race Condition) hoặc chối bỏ lần nộp | **Trung bình** | Dùng transaction khóa ghi (`BEGIN IMMEDIATE`) khi đếm và chèn bài nộp + ghi `audit_logs` (Lab 4) | V12 |
| **F2 / P2 / D2** | **I** (Information disclosure) | Sinh viên đổi ID bài nộp để xem/tải bài người khác (IDOR) hoặc tải tệp nhạy cảm ngoài `uploads/` | **Cao** | Kiểm tra `sub.student_id == current_user.id` hoặc vai trò `teacher`/`admin`; chặn Path Traversal ở hàm tải tệp (Lab 3) | V04, V05 |
| **F2 / P2 / D2** | **D** (Denial of service) | Tải lên tệp kích thước khổng lồ hoặc định dạng nguy hiểm làm cạn đĩa/tài nguyên | **Trung bình** | Cấu hình `MAX_CONTENT_LENGTH` (ví dụ 5–10 MB) và danh sách phần mở rộng cho phép (Lab 3) | V13 |
| **F2 / P2** | **E** (Elevation of privilege) | Sinh viên hoặc tài khoản bất kỳ truy cập chức năng chỉ dành cho giảng viên/admin | **Cao** | Decorator kiểm tra vai trò thống nhất trên mọi route (`Complete mediation`) (Lab 3) | SR05 |
| **F3 / F4 / P3** (Chấm điểm, Tìm kiếm, CSV) | **S** (Spoofing) | Giả mạo yêu cầu POST chấm điểm từ trang web bên ngoài khi giảng viên đang đăng nhập (CSRF) | **Cao** | Bắt buộc CSRF token cho mọi biểu mẫu POST và đặt `SESSION_COOKIE_SAMESITE='Lax'` (Lab 3) | V06, V11 |
| **F3 / F4 / P3** | **T** (Tampering) | Nhập điểm âm/vượt `max_score`; chèn công thức bảng tính vào ghi chú để kích hoạt khi xuất CSV; chèn mã qua `str.format()` | **Cao** | Kiểm tra `0 <= score <= max_score`; vô hiệu hóa tiền tố công thức CSV (`=`, `+`, `-`, `@`); không dùng `str.format()` trên chuỗi người dùng (Lab 4) | V09, V14, V16 |
| **F4 / P3** | **I** (Information disclosure) | Trích xuất dữ liệu nhạy cảm qua SQL Injection ở ô tìm kiếm hoặc thực thi script qua XSS phản xạ | **Cao** | Dùng truy vấn SQL tham số hóa; bật auto-escaping mặc định trong Jinja2, bỏ `Markup()` trên dữ liệu người dùng (Lab 3) | V01, V02 |
| **F4b / P4 / D1** (Quản trị & Sao lưu) | **E** (Elevation of privilege) / **T** | Thực thi mã tùy ý trên máy chủ khi khôi phục tệp sao lưu bằng `pickle.loads` | **Cao** | Loại bỏ hoàn toàn `pickle`; thay bằng JSON kèm kiểm tra schema nghiêm ngặt và xác nhận 2 lớp (Lab 4) | V08 |

---

## 5. Quyết định Kiến trúc (ADR — Architecture Decision Records)

### ADR-001: Chọn Python 3.11+ và quy ước không dùng phần mở rộng C tự viết
- **Bối cảnh**: Hệ thống xử lý chuỗi, biểu mẫu web, tệp tải lên và điểm số cho bài tập lớn môn Kỹ thuật lập trình an toàn; nếu viết bằng C/C++ dễ phát sinh lỗi tràn bộ đệm, đọc/ghi ngoài biên, giải phóng bộ nhớ hai lần.
- **Quyết định**: Sử dụng **Python 3.11+** (CPython runtime được quản lý bộ nhớ tự động) cùng framework Flask; áp dụng quy ước nhóm **"không viết hoặc biên dịch C extension tự viết"**.
- **Hệ quả**: Loại bỏ trực tiếp các lớp lỗ hổng bộ nhớ cấp thấp (tương ứng `MEM30/31-C`, tràn buffer thô ở `STR31-C`), giúp tập trung vào kiểm soát logic, đầu vào, phân quyền và cấu hình web.
- **Rủi ro**: Vẫn tồn tại nguy cơ DoS bộ nhớ/đĩa nếu không giới hạn kích thước upload (`MAX_CONTENT_LENGTH`) hoặc lỗi từ thư viện bên thứ ba có thành phần native — kiểm soát bằng cấu hình giới hạn và `pip-audit`.

### ADR-002: Tái cấu trúc `safesubmit_v0.py` theo mô hình App Factory + Blueprint (`app/`)
- **Bối cảnh**: Phiên bản `v0` gom toàn bộ định tuyến, kết nối CSDL, template và logic vào một tệp duy nhất (~930 dòng), không có ranh giới rõ để đặt tầng kiểm soát truy cập hay kiểm tra đầu vào.
- **Quyết định**: Áp dụng Flask **Application Factory** (`create_app()` trong `app/__init__.py`), tách thành các module `config.py`, `db.py`, `validators.py`, `ui.py` và 4 Blueprint (`auth`, `submissions`, `grading`, `admin`). Trong Lab 2 chỉ tách cấu trúc, giữ nguyên hành vi và đánh dấu lỗ hổng `v0`.
- **Hệ quả**: Tạo ranh giới rõ ràng giữa tầng giao tiếp HTTP, tầng kiểm tra đầu vào (`validators.py`) và tầng dữ liệu (`db.py`); dễ kiểm thử độc lập từng thành phần và đảm bảo test Lab 1 không bị phá vỡ.
- **Rủi ro**: Dễ phát sinh tình trạng vừa tách code vừa sửa lỗi làm lẫn lộn tác động thay đổi — kiểm soát bằng việc chạy lại bộ test Lab 1 ngay sau khi tách xong.

### ADR-003: Dùng `sqlite3` thuần với truy vấn tham số hóa tập trung qua `app/db.py`, không dùng ORM
- **Bối cảnh**: Nhóm cần quan sát trực tiếp câu lệnh SQL để nhận diện rõ bản chất lỗ hổng SQL Injection (`V01`), cơ chế giao dịch nguyên tử (`V12`) và cách khắc phục bằng truy vấn tham số hóa.
- **Quyết định**: Sử dụng thư viện chuẩn `sqlite3`, gom toàn bộ khởi tạo kết nối, schema và hàm truy cập dữ liệu vào `app/db.py` thay vì đưa vào một ORM như SQLAlchemy.
- **Hệ quả**: Mọi câu SQL đều hiển thị tường minh và dễ rà soát theo một đầu mối (`app/db.py`), thuận lợi cho việc kiểm tra thủ công lẫn công cụ SAST.
- **Rủi ro**: Lập trình viên có thể vô tình nối chuỗi trực tiếp vào câu SQL — kiểm soát bằng quy tắc review mã và công cụ phân tích tĩnh (SAST/Bandit/Ruff ở các lab sau).

### ADR-004: Tách thư mục lưu tệp tải lên (`uploads/`) khỏi mã nguồn và tệp tĩnh
- **Bối cảnh**: Nếu lưu tệp do sinh viên nộp chung thư mục với mã nguồn hoặc thư mục phục vụ tĩnh, kết hợp lỗi Path Traversal (`V04`) hoặc không lọc định dạng (`V13`) có thể dẫn tới ghi đè mã nguồn hoặc phục vụ mã độc trực tiếp.
- **Quyết định**: Tách riêng thư mục lưu trữ `uploads/` thông qua cấu hình `get_upload_dir()` trong `app/db.py` (không nằm trong `app/` hay thư mục tĩnh), làm tiền đề cho việc sinh tên tệp ngẫu nhiên phía máy chủ và kiểm tra đường dẫn ở Lab 3.
- **Hệ quả**: Cô lập kho tệp không tin cậy (`D2`) tách khỏi vùng thực thi ứng dụng (`TB2`), giảm thiểu nguy cơ leo thang từ lỗi xử lý tệp.
- **Rủi ro**: Cần bổ sung bước chuẩn hóa tên tệp và giới hạn dung lượng (`MAX_CONTENT_LENGTH`) ở Lab 3 để đóng hoàn toàn lỗ hổng `V04`, `V07`, `V13`.
