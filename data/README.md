# Dữ liệu nghiên cứu (`data/`)

**Chủ trì:** Thành viên C – Thế Tài (Mô-đun lõi `E`)

## 1. Nguồn dữ liệu duy nhất

Theo quyết định `D4` trong [Kế hoạch NCKH v3.4](../docs/plan/nckh-plan.md), đề tài **chỉ sử dụng duy nhất bộ SARD – PHP Test Suite #103** (không ghép thêm CVEfixes, Kaggle, GitHub hoặc mẫu tự sinh vào tập thực nghiệm).

- Tải dữ liệu thô cục bộ vào `data/raw/` (đã được `.gitignore` chặn tuyệt đối để không đẩy lên GitHub Public).
- Danh sách ID/đường dẫn tương ứng từng phân vùng `T1` (train), `T2` (validation), `T3` (test giữ kín) sau khi khử trùng lặp sẽ được lưu trong `data/splits/`.

## 2. Quy tắc chống rò rỉ dữ liệu (Mục 5 & 5.1)

1. Lọc ca `unknown` ở tầng phân tích tĩnh (`K + S`) trước khi đưa vào tập huấn luyện/đánh giá nhị phân.
2. **Xóa toàn bộ comment** (tránh lộ mô tả lỗi trong SARD) và **ký hiệu hóa tên biến/hàm người dùng** (như `$tainted`, `$sanitized` → `VAR1`, `VAR2`) cho **cả đường cơ sở TF-IDF lẫn BLSTM**.
3. Khử trùng lặp và loại xung đột nhãn sau ký hiệu hóa; báo cáo số lượng *unique gadget* còn lại.
4. Chia `T1/T2/T3` tách biệt theo **họ ca / trục sinh tổ hợp** (`Source × Sanitizer × Sink`), không chia ngẫu nhiên các biến thể gần giống nhau.
5. Chỉ fit từ điển TF-IDF và Word2Vec trên `T1`; chỉ chọn siêu tham số trên `T2`; **không mở hoặc chỉnh quy tắc/mô hình theo `T3`** (chạy duy nhất 1 lần ở tháng 03 sau mốc đóng băng).
