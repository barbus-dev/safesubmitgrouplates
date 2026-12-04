# Chính sách Bảo mật — SafeSubmit

## Lưu ý phạm vi sử dụng (Chỉ chạy cục bộ)
> **CẢNH BÁO**: Dự án `SafeSubmit` (đặc biệt phiên bản `safesubmit_v0.py`) được xây dựng cho mục đích học tập và thực hành rà soát bảo mật trong môn **Kỹ thuật lập trình an toàn**.
> - Phiên bản `v0` cố ý chứa các lỗ hổng điển hình (được đánh dấu từ `# V01` đến `# V16`).
> - **CHỈ chạy cục bộ** (`127.0.0.1:5000`) trong môi trường phòng thí nghiệm cô lập.
> - **KHÔNG** triển khai lên mạng công cộng, máy chủ chia sẻ, hoặc sử dụng với dữ liệu thật.

## Quy trình báo cáo lỗ hổng (Trong khuôn khổ môn học)
Nếu phát hiện thêm vấn đề bảo mật ngoài danh sách baseline trong quá trình thực hành:
1. Ghi nhận vị trí mã nguồn (tệp, dòng code), mô tả điều kiện kích hoạt ở mức khái niệm và tác động dự kiến.
2. Cập nhật vào tài liệu phân tích (`docs/01-requirements.md` hoặc `risk_register.csv`) và lưu minh chứng quét công cụ vào `evidence/`.
3. Không chia sẻ công khai mã khai thác hoàn chỉnh ra ngoài phạm vi báo cáo bài thực hành của nhóm/lớp.
