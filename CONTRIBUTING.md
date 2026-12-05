# Hướng dẫn đóng góp & quy tắc làm việc nhóm (CONTRIBUTING)

Tài liệu này cụ thể hóa quy tắc phối hợp kỹ thuật trong Mục 2.2, 2.3 và Mục 5 của [docs/plan/nckh-plan.md](docs/plan/nckh-plan.md).

## 1. Quy ước nhánh (Branching) & gắn thẻ cổng (Tags)

- **`main`**: Luôn ở trạng thái sạch và chạy được; không push trực tiếp khi đã bắt đầu lập trình chung.
- **Git Tags theo cổng kiểm soát:**
  - `v0.1-G1`, `v0.2-G2`, `v0.3-G3`, `v0.4-G4`
  - `v1.0-freeze-G5` (mốc đóng băng quy tắc và mô hình đầu tháng 03/2027 trước khi mở `T3`)
  - `v1.1-final-G6` (bản đóng gói hoàn thiện cuối tháng 04/2027)
- **Nhánh làm việc ngắn theo nhiệm vụ:**
  - Tài liệu / nghiên cứu: `docs/<ten-nhiem-vu>` (ví dụ: `docs/n0-vuldeepecker`, `docs/n4-sard-coverage`)
  - Mô-đun `K` (Trục A): `feat/k-<mo-ta>`
  - Mô-đun `S` (Trục B): `feat/s-<mo-ta>`
  - Mô-đun `E` & CLI (Trục C): `feat/e-<mo-ta>`
  - Sửa lỗi: `fix/<mo-ta>`

## 2. Quy ước duyệt chéo & Teach-back

- **Tháng 11/2026 (nghiên cứu lý thuyết):** Duyệt theo chuyên môn nội dung (`C` duyệt `N3a`, `A/C` duyệt `N2a`, `A` duyệt `N2b-SQLi`, `B/C` duyệt `N0`, `A/B` duyệt `N3b–N3d` và `N4`).
- **Từ tháng 12/2026 (thiết kế & lập trình):** Áp dụng chặt vòng **`A -> C -> B -> A`**:
  - **B (Ngô Ngọc)** duyệt PR của **A (Q.Minh)**
  - **C (Thế Tài)** duyệt PR của **B (Ngô Ngọc)**
  - **A (Q.Minh)** duyệt PR của **C (Thế Tài)**
- **Yêu cầu khi review:**
  - Mỗi sản phẩm/PR cần kèm tóm tắt ngắn (hoặc tài liệu 1 trang với gói nghiên cứu) và ví dụ chạy được.
  - Người duyệt kiểm tra ví dụ và **nêu ít nhất 2 điểm chưa rõ** trong phần bình luận PR.
  - Ở buổi họp duyệt, người duyệt thực hiện **teach-back 8 phút** trình bày lại phần mình duyệt để bảo đảm cả nhóm hiểu toàn hệ thống.

## 3. Quy tắc bất biến (Invariants)

1. **Thay đổi hợp đồng & ca chuẩn (`contracts/`, `test_cases/`):** Bắt buộc mở Pull Request và phải có **cả 3 thành viên (3/3) đồng ý** trước khi merge. Mỗi người chỉ sửa file thuộc mô-đun của mình phụ trách trừ khi có thỏa thuận qua PR.
2. **Không commit dữ liệu thô & trọng số mô hình:** Tuyệt đối không đưa file gốc của SARD PHP #103, tập `.jsonl` lớn hoặc weights (`.pt`, `.pkl`, `.bin`, `.model`) lên repo Public (đã chặn qua `.gitignore`).
3. **Chống rò rỉ dữ liệu & bảo vệ tập kiểm tra `T3`:**
   - Phải xóa toàn bộ comment và ký hiệu hóa tên biến/hàm người dùng (tránh lộ biến kiểu `$tainted`, `$sanitized`) cho **cả đường cơ sở TF-IDF lẫn BLSTM**.
   - Bộ vector hóa (TF-IDF, Word2Vec) chỉ được fit trên `T1`.
   - **Không mở hoặc chỉnh quy tắc/mô hình dựa trên `T3`**; tập `T3` chỉ chạy đánh giá duy nhất một lần sau mốc đóng băng `v1.0-freeze-G5`.
4. **Nhật ký gán nhãn:** Mọi chỉnh sửa quy tắc gán nhãn bắt buộc ghi lại ngày, lý do và nội dung thay đổi trong [docs/labeling/CHANGELOG.md](docs/labeling/CHANGELOG.md).
