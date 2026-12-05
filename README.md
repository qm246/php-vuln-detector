# PHP Vulnerability Detector (NCKH)

Đề tài NCKH: **Xây dựng hệ thống phát hiện lỗ hổng trên web**  
Giảng viên hướng dẫn: **PGS. TS. Lê Trọng Vĩnh**  
Nhóm thực hiện: **A – Q.Minh**, **B – Ngô Ngọc**, **C – Thế Tài**

## 1. Tổng quan & phạm vi đề tài

- **Ngôn ngữ mục tiêu:** PHP
- **Ba nhóm lỗ hổng trọng tâm (khóa phạm vi):**
  - `CWE-89`: SQL Injection (SQLi)
  - `CWE-79`: Cross-Site Scripting (XSS)
  - `CWE-78`: OS Command Injection (CmdI)
  - *(Không đưa Path Traversal và DAST vào phạm vi đề tài.)*
- **Bộ dữ liệu duy nhất:** **SARD – PHP Test Suite #103** (chia phân vùng `T1` / `T2` / `T3` tách biệt theo họ ca và trục sinh tổ hợp; đóng băng quy tắc/mô hình trước khi mở `T3`).
- **Phương pháp & câu hỏi nghiên cứu (`RQ1`–`RQ4`):** Kết hợp phân tích tĩnh theo hướng VulDeePecker (`Key Point -> Slicing -> Code Gadget`) với mô hình học sâu **BLSTM**, đối chứng công bằng với đường cơ sở **TF-IDF** (trên đầu vào đã xóa toàn bộ comment và ký hiệu hóa) và thực hiện thí nghiệm ablation để đánh giá đóng góp của từng thành phần.
- **Đầu ra:** CLI với báo cáo JSON và HTML; hợp đồng `Finding` phân loại ba mức kết luận (`vulnerable`, `sanitized`, `unknown`).

Chi tiết toàn bộ kế hoạch nghiên cứu và kỹ thuật xem tại [docs/plan/nckh-plan.md](docs/plan/nckh-plan.md).

## 2. Phân công nhóm theo ma trận 2 chiều

| Thành viên | Mô-đun lõi (chiều ngang) | Chuyên đề CWE (chiều dọc) | Duyệt chéo (từ tháng 12) |
| :--- | :--- | :--- | :--- |
| **A – Q.Minh** | `K` – Key Point, Rules YAML/JSON, Sink/Sanitizer, ngữ cảnh HTML nhẹ, xóa comment & ký hiệu hóa | `CWE-79` (XSS) | Được duyệt bởi **B** |
| **B – Ngô Ngọc** | `S` – Parser (`tree-sitter-php`, grammar `php`), def-use, slicing, sinh Code Gadget | `CWE-89` (SQL Injection) | Được duyệt bởi **C** |
| **C – Thế Tài** | `E` – Dữ liệu SARD #103, gán nhãn, TF-IDF/BLSTM, đánh giá, ablation, CLI & báo cáo | `CWE-78` (Command Injection) | Được duyệt bởi **A** |

## 3. Cấu trúc thư mục

```text
php-vuln-detector/
├── .github/                  # PR/Issue templates và CODEOWNERS
├── contracts/                # Hợp đồng Finding, Code Gadget JSONL, giao diện HTML text (cần 3/3 approve)
├── data/                     # Hướng dẫn tải SARD #103 (raw bị gitignore) và danh sách ID split T1/T2/T3
├── docs/
│   ├── labeling/             # Nhật ký thay đổi quy tắc gán nhãn
│   ├── plan/                 # Bản kế hoạch NCKH chính thức (v3.4)
│   ├── report/               # Báo cáo Bậc 2, Báo cáo cuối, Slide
│   └── research/             # Tổng hợp các nhiệm vụ nghiên cứu tháng 11 (N0–N4)
├── rules/                    # Quy tắc Source/Sink/Sanitizer (YAML/JSON tách khỏi code)
├── scripts/                  # Script thống kê dataset, khử trùng lặp, tính Cohen's kappa
├── src/php_vuln_detector/
│   ├── cli/                  # Pipeline end-to-end, CLI, xuất báo cáo JSON/HTML
│   ├── keypoint/             # Mô-đun K (Trục A)
│   ├── ml/                   # Mô-đun E (Trục C)
│   └── slicer/               # Mô-đun S (Trục B)
├── test_cases/               # Bộ ca chuẩn nhỏ theo cwe79/, cwe89/, cwe78/ (cần 3/3 approve)
├── tests/                    # Unit test & regression test theo hợp đồng
├── CONTRIBUTING.md           # Quy ước nhánh, duyệt chéo, teach-back 8 phút
├── GEMINI.md                 # Ngữ cảnh dự án cho Antigravity
└── pyproject.toml            # Khóa môi trường Python 3.11 / 3.12 và dependencies
```

## 4. Yêu cầu môi trường

- **Python:** Chốt **3.11 hoặc 3.12** (`requires-python = ">=3.11,<3.13"` trong `pyproject.toml`) để tương thích ổn định với `tree-sitter-php`, `torch`, và `gensim`.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[parser,ml,dev]"
```

## 5. Lộ trình cổng kiểm soát (`G1`–`G6`)

| Cổng | Thời điểm | Trọng tâm |
| :--- | :--- | :--- |
| **G1** | 30/11/2026 | Hoàn thành nghiên cứu nền tảng `N0`–`N4` và gói quyết định |
| **G2** | 31/12/2026 | Xác minh độ phủ/trục tổ hợp SARD #103, thử parser PHP mẫu nhỏ, 30 gadget thí điểm (giảm tải thi KTHP) |
| **G3** | 31/01/2027 | MVP-lite ưu tiên SQLi, tập vàng 100 gadget kiểm định ánh xạ nhãn, TF-IDF & BLSTM bước đầu trên `T1` |
| **G4** | 28/02/2027 | MVP end-to-end cho cả 3 CWE từ thư mục đến báo cáo JSON/HTML |
| **G5** | 31/03/2027 | Đóng băng quy tắc/mô hình, đánh giá duy nhất một lần trên `T3`, ablation & phân tích ca nhạy cảm |
| **G6** | 30/04/2027 | Đóng gói, người ngoài cài chạy được, hoàn thiện báo cáo & diễn tập bảo vệ (đầu 05/2027 nộp/bảo vệ) |

Xem thêm quy trình làm việc nhóm tại [CONTRIBUTING.md](CONTRIBUTING.md).
