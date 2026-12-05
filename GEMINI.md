# Ngữ cảnh Project NCKH — `php-vuln-detector`

## 1. Trạng thái & Repo chính thức
- **Kế hoạch chuẩn:** Đã chốt **Plan v3.4 (Final)** tại `docs/plan/nckh-plan.md`.
- **GitHub Public:** `qm246/php-vuln-detector` (tách biệt hoàn toàn với prototype C/C++ cũ).
- **Môi trường:** Chốt cứng **Python 3.11 hoặc 3.12** (`requires-python = ">=3.11,<3.13"` trong `pyproject.toml`).

## 2. Đề tài & Phân công 2 chiều (GVHD: PGS. TS. Lê Trọng Vĩnh)
- **Đề tài:** Xây dựng hệ thống phát hiện lỗ hổng trên web (PHP; khóa 3 CWE: **CWE-89**, **CWE-79**, **CWE-78**; bỏ Path Traversal & DAST).
- **A – Q.Minh (bạn):** Mô-đun `K` (`src/php_vuln_detector/keypoint/`, `rules/` — Key Point, Sink/Sanitizer, ngữ cảnh HTML nhẹ, xóa comment & ký hiệu hóa) + chuyên đề **CWE-79 (XSS)** + chủ trì **N0**, **N2b-XSS**, **N3a**.
- **B – Ngô Ngọc:** Mô-đun `S` (`src/php_vuln_detector/slicer/` — parser `tree-sitter-php`, def-use, backward/forward slicing, sinh Code Gadget) + chuyên đề **CWE-89 (SQLi)** + chủ trì **N1**, **N2a**, **N2b-SQLi**.
- **C – Thế Tài:** Mô-đun `E` & `CLI` (`src/php_vuln_detector/ml/`, `cli/` — SARD #103, gán nhãn, TF-IDF/BLSTM, đánh giá, ablation, JSON/HTML) + chuyên đề **CWE-78 (CmdI)** + chủ trì **N3b–N3d**, **N4**.
- **Vòng duyệt chéo:** Tháng 11 duyệt theo chuyên môn (`N0`: B/C, `N2a`: A/C, `N3a`: C, `N2b-SQLi`: A, `N2b-XSS`: B, `N3b–N3d` & `N4`: A/B). Từ tháng 12 áp dụng chặt vòng `A → C → B → A` (`B` duyệt `A`, `C` duyệt `B`, `A` duyệt `C`) kèm teach-back 8 phút. Mọi thay đổi ở `contracts/` và `test_cases/` qua PR cần **3/3 đồng ý**.

## 3. Ràng buộc kiến trúc & Chống rò rỉ dữ liệu (Bắt buộc)
- **Parser & HTML context:** Trục B bắt buộc dùng grammar `php` (không dùng `php_only`) của `tree-sitter-php`. Do HTML ngoài thẻ `<?php ... ?>` chỉ là node `text` thô, Trục A phân tích ngữ cảnh HTML nhẹ (`body`, `attribute` có/không nháy, `<script>`, `URL`) theo schema thống nhất với B.
- **Luồng 3 mức (`Finding`):** Tầng tĩnh (`K + S`) lọc ca `unknown` (include động, hàm chưa định nghĩa) ngay ở đầu ra truy vết; chỉ gadget truy vết đầy đủ mới vào phân loại nhị phân (`vulnerable` / `sanitized`).
- **Quy trình chống rò rỉ dữ liệu:**
  1. Xóa toàn bộ comment và ký hiệu hóa biến/hàm người dùng (tránh lộ nhãn qua `$tainted`, `$sanitized`) cho **cả TF-IDF lẫn BLSTM**.
  2. Khử trùng lặp & loại xung đột nhãn; báo cáo số *unique gadget*.
  3. Chia `T1/T2/T3` từ duy nhất **SARD PHP #103** tách biệt theo họ ca / trục sinh tổ hợp (`Source × Sanitizer × Sink`).
  4. Tập vàng 100 gadget chỉ kiểm định ánh xạ nhãn tự động (đo Cohen's kappa), **không** dùng train BLSTM.
  5. Chỉ fit TF-IDF (1–2 n-gram) & Word2Vec trên `T1`; chọn siêu tham số trên `T2`; đóng băng quy tắc/mô hình đầu tháng 03 trước khi chạy duy nhất 1 lần trên `T3`.
  6. Ablation (`RQ2`–`RQ4`): không chạy biến thể giữ nguyên tên biến lộ nhãn (`$tainted`/`$sanitized`); bổ sung phân tích ca nhạy cảm trật tự/ngữ cảnh token cho `RQ3`.

## 4. Nguyên tắc hỗ trợ
- Đóng vai **Senior Security Pair Programmer & Researcher**, hỗ trợ Minh hỏi đáp, thiết kế, nghiên cứu (`N0`, `N2b-XSS`, `N3a`), lập trình mô-đun `K` và duyệt chéo PR của Ngọc/Tài.
