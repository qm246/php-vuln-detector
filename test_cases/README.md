# Bộ ca chuẩn (`test_cases/`)

> **Quy tắc bắt buộc:** Mọi thay đổi trong thư mục `test_cases/` bắt buộc mở Pull Request và phải có **cả 3 thành viên (3/3) đồng ý** trước khi merge (Mục 2.3, Plan v3.4).

Thư mục lưu các mẫu PHP nhỏ tự soạn dùng làm đầu vào kiểm thử chung cho cả 3 trục (`K`, `S`, `E`):
- `cwe79/`: Cross-Site Scripting (bao phủ các ngữ cảnh HTML `body`, `attribute` có/không nháy, `<script>`, `URL`)
- `cwe89/`: SQL Injection (nối chuỗi, truy vấn tham số hóa, ép kiểu/allowlist)
- `cwe78/`: Command Injection (`exec`, `shell_exec`, backtick, `escapeshellarg`)

Mỗi nhóm cần có đủ ca `vulnerable`, `sanitized`, `unknown`, và bổ sung **nhóm ca nhạy cảm với trật tự/ngữ cảnh token** (ví dụ Sanitizer đặt sai ngữ cảnh HTML, hoặc Sanitizer áp dụng lên biến khác trước khi nối vào Sink) phục vụ kiểm chứng `RQ3`.
