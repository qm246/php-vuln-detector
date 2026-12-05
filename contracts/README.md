# Hợp đồng dữ liệu (`contracts/`)

> **Quy tắc bắt buộc:** Mọi thay đổi trong thư mục `contracts/` bắt buộc mở Pull Request và phải có **cả 3 thành viên (3/3) đồng ý** trước khi merge (Mục 2.3, Plan v3.4).

Thư mục này sẽ chứa các schema chính thức (được chốt bản nháp trong tháng 12/2026 cho cổng `G2`):

## 1. Hợp đồng `Finding` (Đầu ra phát hiện lỗ hổng)

Mỗi phát hiện cần bao gồm các trường tối thiểu:
- `file`: đường dẫn tệp chứa Sink
- `sink_line`: dòng của Sink
- `cwe`: nhóm lỗ hổng (`CWE-89`, `CWE-79`, `CWE-78`)
- `sink`: tên/biểu thức Sink
- `source`: tên/nguồn dữ liệu đầu vào (ví dụ superglobal)
- `trace`: dãy câu lệnh trên đường đi dữ liệu (mỗi bước có trường `file` để sẵn sàng liên tệp)
- `sanitizers`: danh sách Sanitizer gặp trên đường đi dữ liệu
- `verdict`: kết luận ba mức (`vulnerable`, `sanitized`, `unknown`)

**Kiến trúc luồng xử lý 3 mức:** Tầng phân tích tĩnh (`K + S`) lọc ra các ca `unknown` (include động, hàm chưa định nghĩa, không đủ căn cứ truy vết) ngay ở đầu ra truy vết; chỉ đưa các gadget truy vết đầy đủ vào mô hình phân loại nhị phân (`vulnerable` / `sanitized`) hoặc tầng kết hợp.

## 2. Định dạng `Code Gadget JSONL` (Mục 4.6)

Mỗi dòng JSONL tương ứng một gadget gồm 10 trường:
1. Mã mẫu
2. CWE
3. Nguồn
4. Tệp
5. Dòng của Sink
6. Danh sách dòng của gadget
7. Token sau xóa comment & ký hiệu hóa
8. Nhãn (`1` = `vulnerable`, `0` = `sanitized`, `unknown`)
9. Kiểu nhãn (tự động hay tập vàng)
10. Họ ca (phục vụ chia `T1/T2/T3` theo họ ca/trục sinh tổ hợp)

## 3. Giao diện vùng HTML `text` (Phối hợp Trục A – Trục B)

Do `tree-sitter-php` (grammar `php`) coi phần HTML ngoài thẻ `<?php ... ?>` là node `text` thô, A và B sẽ chốt schema trao đổi vùng HTML `text` bao quanh `echo`/`print` vào tháng 12 để Trục A phân loại ngữ cảnh HTML (`body`, `attribute` có nháy, `attribute` không nháy, `<script>`, `URL`).
