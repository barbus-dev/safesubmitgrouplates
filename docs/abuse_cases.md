# Tài liệu Abuse Cases — SafeSubmit (Lab 1)

Tài liệu mô tả 6 kịch bản lạm dụng tiêu biểu ở mức khái niệm nhằm làm cơ sở thiết kế kiểm thử và khắc phục ở các bài lab tiếp theo.

---

## AC01: Vượt qua xác thực & rò rỉ dữ liệu qua truy vấn tìm kiếm
- **Ai**: Người dùng chưa đăng nhập hoặc sinh viên có tài khoản thường.
- **Mục đích**: Đăng nhập trái phép vào tài khoản giảng viên/admin hoặc trích xuất dữ liệu từ các bảng khác trong CSDL.
- **Các bước**:
  1. Gửi dữ liệu đặc biệt vào biểu mẫu đăng nhập hoặc ô tìm kiếm bài nộp.
  2. Lợi dụng việc ứng dụng ghép chuỗi trực tiếp vào câu lệnh SQL để thay đổi logic truy vấn.
- **Hậu quả**: Mất tính bảo mật (C) và toàn vẹn (I) của toàn bộ hệ thống dữ liệu.
- **Biện pháp dự kiến**: Sử dụng truy vấn tham số hóa (Parameterized Queries) và kiểm tra chặt kiểu/độ dài đầu vào (SR02).

## AC02: Truy cập trái phép bài nộp của sinh viên khác (IDOR)
- **Ai**: Sinh viên đã đăng nhập.
- **Mục đích**: Xem hoặc tải bài nộp, ghi chú, điểm số của sinh viên khác để sao chép bài.
- **Các bước**:
  1. Đăng nhập bằng tài khoản sinh viên hợp lệ.
  2. Thay đổi tham số định danh bài nộp trên đường dẫn xem chi tiết hoặc tải tệp.
- **Hậu quả**: Rò rỉ bài làm của sinh viên khác, vi phạm quy chế thi/kiểm tra.
- **Biện pháp dự kiến**: Kiểm tra quyền sở hữu (`student_id == current_user.id`) hoặc vai trò `teacher`/`admin` trước khi trả dữ liệu (SR05).

## AC03: Ghi đè tệp hệ thống hoặc chèn mã độc qua chức năng Upload / Download
- **Ai**: Sinh viên hoặc kẻ tấn công có quyền nộp bài.
- **Mục đích**: Thoát khỏi thư mục lưu bài nộp để đọc tệp nhạy cảm hoặc ghi đè tệp hệ thống, hoặc làm cạn kiệt dung lượng đĩa.
- **Các bước**:
  1. Gửi tên tệp chứa ký tự điều hướng thư mục khi tải lên hoặc yêu cầu tải xuống.
  2. Tải lên tệp có kích thước quá lớn hoặc định dạng không hợp lệ.
- **Hậu quả**: Lộ thông tin cấu hình/CSDL, hỏng dữ liệu hoặc gián đoạn dịch vụ (A).
- **Biện pháp dự kiến**: Chuẩn hóa tên tệp (`secure_filename` + UUID), xác minh đường dẫn nằm trong thư mục gốc, kiểm tra định dạng/kích thước tệp và ghi tệp nguyên tử (SR04).

## AC04: Chấm điểm trái phép qua giả mạo yêu cầu (CSRF) & sửa miền giá trị điểm
- **Ai**: Sinh viên hoặc bên thứ ba lừa giảng viên truy cập liên kết bên ngoài.
- **Mục đích**: Thay đổi điểm bài nộp của mình thành điểm tối đa hoặc điểm bất thường (âm / vượt trần).
- **Các bước**:
  1. Tạo biểu mẫu ẩn gửi yêu cầu POST tới đường dẫn chấm điểm khi giảng viên đang đăng nhập.
  2. Gửi giá trị điểm nằm ngoài phạm vi hợp lệ của bài tập.
- **Hậu quả**: Sai lệch kết quả học tập, mất toàn vẹn dữ liệu điểm (I).
- **Biện pháp dự kiến**: Bổ sung CSRF token cho mọi form thay đổi trạng thái, đặt cookie `SameSite`, và kiểm tra miền giá trị `0 <= score <= max_score` (SR05, SR06).

## AC05: Thực thi mã từ xa qua khôi phục sao lưu hoặc chèn mã qua HTML/CSV
- **Ai**: Giảng viên bị chiếm quyền hoặc người dùng nhập dữ liệu độc hại.
- **Mục đích**: Chạy mã tùy ý trên máy chủ khi khôi phục sao lưu, thực thi script trên trình duyệt giảng viên, hoặc kích hoạt công thức khi giảng viên mở tệp CSV bằng phần mềm bảng tính.
- **Các bước**:
  1. Nộp ghi chú hoặc nhận xét có thẻ HTML/script để hiển thị thô khi xem trang.
  2. Nộp chuỗi bắt đầu bằng ký tự công thức để xuất ra tệp CSV, hoặc tải tệp sao lưu định dạng pickle không đáng tin cậy.
- **Hậu quả**: Chiếm quyền điều khiển máy chủ hoặc máy trạm của giảng viên.
- **Biện pháp dự kiến**: Bật auto-escaping HTML, thay `pickle` bằng JSON có kiểm tra schema, và vô hiệu hóa tiền tố công thức khi xuất CSV (SR03, SR06).

## AC06: Vượt giới hạn 3 lần nộp bài bằng tranh chấp đồng thời (Race Condition)
- **Ai**: Sinh viên sử dụng công cụ gửi nhiều yêu cầu song song.
- **Mục đích**: Nộp nhiều hơn 3 lần quy định cho một bài tập.
- **Các bước**:
  1. Gửi đồng thời nhiều yêu cầu nộp bài tại thời điểm số lần đã nộp là 2.
  2. Các yêu cầu cùng vượt qua bước kiểm tra đếm trước khi bản ghi mới được chèn vào CSDL.
- **Hậu quả**: Vi phạm quy tắc nghiệp vụ của hệ thống, làm sai lệch dữ liệu nộp bài.
- **Biện pháp dự kiến**: Thực hiện kiểm tra và chèn trong giao dịch nguyên tử (`BEGIN IMMEDIATE`) hoặc ràng buộc mức CSDL (SR07).
