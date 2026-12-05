## Tóm tắt thay đổi
<!-- Mô tả ngắn gọn nội dung thay đổi và ví dụ chạy được -->

## Cổng kiểm soát & Trục liên quan
- **Milestone / Cổng:** <!-- G1 / G2 / G3 / G4 / G5 / G6 -->
- **Trục:** <!-- A (K - Key Point/Rules) | B (S - Parser/Slicer) | C (E - Data/ML/CLI) -->
- **CWE liên quan:** <!-- CWE-79 (XSS) | CWE-89 (SQLi) | CWE-78 (CmdI) | Chung -->

## Checklist kỹ thuật
- [ ] Chỉ sửa các tệp thuộc phạm vi phụ trách (hoặc đã thống nhất trước).
- [ ] Nếu thay đổi `contracts/` hoặc `test_cases/`: đã gắn tag cả 3 thành viên và chờ **3/3 approve**.
- [ ] Không commit dữ liệu thô SARD #103, model weights, hay dữ liệu chưa xóa comment / chưa ký hiệu hóa biến lộ nhãn (`$tainted`, `$sanitized`).
- [ ] Đã kiểm tra trên ví dụ chạy được hoặc test liên quan.
- [ ] Nếu chỉnh quy tắc gán nhãn: đã cập nhật `docs/labeling/CHANGELOG.md`.

## Dành cho Người duyệt (Reviewer — Teach-back)
- **Vòng duyệt chuẩn (từ T12):** B duyệt A | C duyệt B | A duyệt C
- **Ít nhất 2 điểm chưa rõ / câu hỏi phản biện:**
  1. 
  2. 
- [ ] Đã kiểm tra ví dụ chạy được và sẵn sàng **teach-back 8 phút** ở buổi họp duyệt.
