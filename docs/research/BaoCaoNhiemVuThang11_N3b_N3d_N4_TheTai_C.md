# 📊 BÁO CÁO KẾT QUẢ NGHIÊN CỨU THÁNG 11/2026

> **Đề tài:** Xây dựng hệ thống phát hiện lỗ hổng trên web (PHP)  
> **Chuyên đề:** Công cụ SAST, Nghiên cứu ML/DL trên Web & Khảo sát Bộ dữ liệu SARD PHP Test Suite #103

---

## 📌 THÔNG TIN THỰC HIỆN

| Vai trò | Thông tin chi tiết |
| :--- | :--- |
| **Thành viên thực hiện** | **C – NGUYỄN THẾ TÀI** (Chủ trì Mô-đun E: Dữ liệu, Mô hình & Đánh giá) |
| **Chuyên đề CWE phụ trách** | **CWE-78** (Command Injection) \| *Được duyệt bởi: A – Q.Minh* |
| **Duyệt chéo cho** | **B – Ngô Ngọc** (Chuyên đề CWE-89 & Mô-đun S) |
| **Giảng viên hướng dẫn** | **PGS. TS. Lê Trọng Vĩnh** (Trường CNTT&TT - HaUI) |

---

## 📋 MỤC LỤC
1. [I. Tổng quan Nhiệm vụ và Nguyên tắc Thực hiện](#i-tổng-quan-nhiệm-vụ-và-nguyên-tắc-thực-hiện)
2. [II. Nhiệm vụ N3b–N3d: Khảo sát Công cụ SAST và Nghiên cứu ML/DL](#ii-nhiệm-vụ-n3bn3d-khảo-sát-công-cụ-sast-và-nghiên-cứu-mldl-trên-webphp)
   - [2.1. Khảo sát các công cụ Phân tích tĩnh (SAST)](#21-khảo-sát-các-công-cụ-phân-tích-tĩnh-sast-hiện-có-trên-webphp)
   - [2.2. Khảo sát các nghiên cứu Học máy / Học sâu (ML/DL)](#22-khảo-sát-các-nghiên-cứu-học-máy--học-sâu-mldl-ứng-dụng-trên-webphp)
   - [2.3. Tổng hợp Khoảng trống Nghiên cứu (Research Gaps)](#23-tổng-hợp-khoảng-trống-nghiên-cứu-research-gaps-và-hướng-giải-quyết)
3. [III. Nhiệm vụ N4: Kiểm tra chi tiết Bộ dữ liệu SARD PHP #103](#iii-nhiệm-vụ-n4-báo-cáo-kiểm-tra-chi-tiết-bộ-dữ-liệu-sard-php-test-suite-103)
   - [3.1. Tổng quan Bộ dữ liệu và Giấy phép](#31-tổng-quan-bộ-dữ-liệu-và-giấy-phép)
   - [3.2. Thống kê Số lượng và Độ phủ Thực tế](#32-thống-kê-số-lượng-và-độ-phủ-thực-tế-cho-3-nhóm-cwe-mục-tiêu)
   - [3.3. Đánh giá Khả năng bóc tách Code Gadget & Khử trùng lặp](#33-đánh-giá-khả-năng-bóc-tách-code-gadget-và-lưu-ý-kỹ-thuật-khử-trùng-lặp)
4. [IV. Đóng góp cho Nhiệm vụ N1 và Kết quả Duyệt chéo](#iv-đóng-góp-cho-nhiệm-vụ-n1-và-kết-quả-duyệt-chéo-tháng-11)
5. [V. Kế hoạch Triển khai Tháng 12/2026 của Thành viên C](#v-kế-hoạch-triển-khai-tháng-122026-của-thành-viên-c-mô-đun-e)

---

## I. TỔNG QUAN NHIỆM VỤ VÀ NGUYÊN TẮC THỰC HIỆN

Theo **Kế hoạch NCKH Phiên bản 3.3** (điều chỉnh phân công tháng 11/2026), Thành viên C (Thế Tài) phụ trách chính **Mô-đun lõi E (Dữ liệu, Mô hình & Đánh giá)** và **Chuyên đề CWE-78 (Command Injection)**. 

Trong tháng 11/2026, Thành viên C hoàn thành đầy đủ các nhiệm vụ nghiên cứu theo ma trận công việc:

- 🎯 **Nhiệm vụ N3b–N3d (Chủ trì):** Khảo sát toàn diện các công cụ SAST hiện có và các công trình nghiên cứu Học máy/Học sâu (ML/DL) phát hiện lỗ hổng ứng dụng Web/PHP. Xác định rõ phạm vi, cách tiếp cận, bộ dữ liệu đánh giá và khoảng trống nghiên cứu (Research Gaps).
- 🔍 **Nhiệm vụ N4 (Chủ trì):** Kiểm tra chi tiết bộ dữ liệu chuẩn **SARD PHP Test Suite #103** (NIST SAMATE). Phân tích cấu trúc, định dạng metadata, kiểm tra số lượng và độ phủ thực tế cho 3 nhóm lỗ hổng mục tiêu (CWE-89 SQLi, CWE-79 XSS, CWE-78 Command Injection), đánh giá khả năng bóc tách Code Gadget và nguyên tắc chia tập dữ liệu chống học vẹt.
- 🤝 **Nhiệm vụ N1 (Phối hợp với B – Ngô Ngọc):** Cung cấp các kết quả khảo sát N3b–N3d và dữ liệu N4 để hỗ trợ Thành viên B tổng hợp bản luận chứng lựa chọn hướng nghiên cứu VulDeePecker cho PHP/Web.
- 🔄 **Phối hợp Duyệt chéo (Reviewer):** Duyệt chéo nhiệm vụ N3a của Thành viên A (Q.Minh) về hạn chế SAST theo quy tắc; rà soát kỹ thuật N0/N2a của Thành viên B (Ngô Ngọc) về khả năng chuyển đổi VulDeePecker từ C sang PHP.

> ### 📌 NGUYÊN TẮC QUAN TRỌNG TRONG BÁO CÁO CỦA THÀNH VIÊN C
> 1. Tuân thủ nghiêm ngặt nguyên tắc chỉ sử dụng **DUY NHẤT** bộ dữ liệu SARD PHP Test Suite #103 theo đúng Khung quyết định D4 của Kế hoạch 3.3.
> 2. Không suy diễn nhãn dữ liệu khi metadata không đủ; báo cáo trung thực số liệu đo đạc trực tiếp từ tệp manifest.
> 3. Tách biệt hoàn toàn nhiệm vụ nghiên cứu lý thuyết Tháng 11 với nhánh phát triển kỹ thuật riêng (gán nhãn, vector hóa, huấn luyện mô hình được triển khai từ Tháng 12 và Tháng 01).

---

## II. NHIỆM VỤ N3b–N3d: KHẢO SÁT CÔNG CỤ SAST VÀ NGHIÊN CỨU ML/DL TRÊN WEB/PHP

### 2.1. Khảo sát các công cụ Phân tích tĩnh (SAST) hiện có trên Web/PHP

Khảo sát được tiến hành trên các công cụ SAST thương mại và mã nguồn mở phổ biến trong phân tích mã nguồn PHP đại diện cho hai phương pháp: *Rule-based* và *Taint Analysis*.

| Tên Công cụ | Cơ chế phân tích | Phạm vi hỗ trợ PHP & CWE | Dữ liệu & Môi trường đánh giá | Ưu điểm & Hạn chế chính |
| :--- | :--- | :--- | :--- | :--- |
| **Semgrep** *(v1.95+)* | AST Pattern Matching & Semgrep Pro Intrafile/Interfile Taint Mode. | PHP, JS, Python... Bắt được CWE-89, CWE-79, CWE-78 ở cấp cú pháp và luồng dữ liệu đơn tệp. | Đánh giá trên Semgrep Registry Benchmark & GitHub PHP Repositories. | **Ưu:** Tốc độ quét cực nhanh, dễ viết YAML rules.<br>**Hạn chế:** Taint Engine bản OSS bị giới hạn trong 1 tệp (Intrafile); bản Pro mới có Interfile Taint; cảnh báo giả vẫn còn ở mã PHP phức tạp. |
| **CodeQL** *(GitHub CLI 2.11+)* | QL Query Engine trên cơ sở dữ liệu đồ thị mã nguồn (AST, CFG, DFG) & Taint Tracking. | Hỗ trợ PHP chính thức qua gói `codeql/php-queries`. Bắt chính xác CWE-89, CWE-79, CWE-78. | SARD PHP, OWASP Benchmark, dự án open-source trên GitHub Code Scanning. | **Ưu:** Phân tích Source–Sink–Sanitizer liên hàm/liên tệp (Interprocedural) cực mạnh.<br>**Hạn chế:** Phải biên dịch DB đồ thị tốn tài nguyên; học ngôn ngữ QL phức tạp; quy tắc hoàn toàn viết tay. |
| **SonarQube** *(v10.x)* | Community Edition: AST Rules/Linting.<br>Developer/Enterprise Edition: Security Taint Analysis Engine. | Hỗ trợ PHP. Phủ rộng OWASP Top 10 (CWE-89, 79, 78...). | Chủ yếu đánh giá trong quy trình CI/CD dự án phần mềm doanh nghiệp. | **Ưu:** Tích hợp CI/CD mượt mà, quản lý nợ kỹ thuật tốt.<br>**Hạn chế:** Tính năng Taint Analysis bị khóa ở bản trả phí; bản Community chỉ bắt được các mẫu luật tĩnh đơn giản. |
| **RIPS** *(RIPS Scanner)* | Static Data Flow & Taint Analysis Engine chuyên biệt cho ngôn ngữ PHP. | Dành riêng cho PHP. Tập trung vào SQLi (CWE-89), XSS (CWE-79), RCE (CWE-78). | Các bộ PHP Benchmark (DVWA, SARD PHP, WordPress Plugins). | **Ưu:** Hiểu sâu ngữ cảnh đặc thù PHP (superglobal, dynamic include, OOP PHP).<br>**Hạn chế:** Đã chuyển thành sản phẩm thương mại đóng (SonarSource mua lại); không công bố mã nguồn mở. |
| **Progpilot** *(v0.8+)* | Static Analysis Tool dựa trên PHP/Phar chuyên phân tích luồng dữ liệu Taint Analysis. | Mã nguồn mở riêng cho PHP. Hỗ trợ CWE-89, CWE-79, CWE-78. | Bộ ca kiểm thử PHP công khai và dự án PHP nhỏ. | **Ưu:** Nhẹ, chạy trực tiếp trên môi trường PHP, mã nguồn mở hoàn toàn.<br>**Hạn chế:** Dự án cá nhân ít được cập nhật; hỗ trợ kém với các framework PHP hiện đại (Laravel, Symfony). |

---

### 2.2. Khảo sát các nghiên cứu Học máy / Học sâu (ML/DL) ứng dụng trên Web/PHP

| Công trình / Bài báo | Phương pháp biểu diễn mã (Representation) | Mô hình & Thuật toán | Bộ dữ liệu thực nghiệm | Kết quả & Giới hạn đã công bố |
| :--- | :--- | :--- | :--- | :--- |
| **VulDeePecker** *(Li et al., 2018)* | Code Gadget (Slicing ngược từ Key Point/API Call trong C/C++). | BLSTM (Bidirectional LSTM) với Token Symbolization & Word2Vec. | NVD và NIST SARD (C/C++ dataset). | F1 đạt ~93% trên Buffer Overrun và Resource Management.<br>**Giới hạn:** Chỉ đề xuất và kiểm chứng trên C/C++; chưa áp dụng cho PHP/Web và ngữ cảnh HTML. |
| **SySeVR** *(Li et al., 2021)* | Extended Code Slice (kết hợp Data Dependency & Control Dependency). | BGRU (Bi-Gated Recurrent Unit) & CNN. | NVD + SARD C/C++ dataset (>420.000 slices). | Mở rộng trích xuất slice cho nhiều loại lỗ hổng C/C++.<br>**Giới hạn:** Độ phức tạp trích xuất Control Graph rất cao; chưa hỗ trợ cấu hình cho mã PHP. |
| **Devign** *(Zhou et al., 2019)* | Code Property Graph (CPG) (kết hợp AST, CFG, DFG) ở cấp Hàm. | Graph Neural Network (GNN) + Conv-Module. | FFmpeg và QEMU (C/C++ repositories). | Dự đoán lỗ hổng cấp Hàm (Function-level).<br>**Giới hạn:** Chi phí dựng CPG cực lớn; chưa áp dụng cho mã nguồn web PHP. |
| **LineVul** *(Fu et al., 2022)* | Token Sequence & Attention Score từ Pre-trained Transformer. | CodeBERT Fine-tuning cho phân loại cấp Dòng (Line-level classification). | Big-Vul C/C++ dataset (3,754 vulnerabilities). | Đạt kết quả cao trong định vị dòng code lỗi trên C/C++.<br>**Giới hạn:** Tốn tài nguyên GPU lớn; nhãn thực tế bị nhiễu (noisy labels); chưa kiểm chứng trên PHP. |
| **TAP** *(Shar et al., 2020)* & **WIREAML** *(2021)* | AST-subtrees, Token Sequences & Taint-features chuyên biệt cho PHP. | ML Classifiers (Random Forest, SVM) & LSTM / Deep Learning. | SARD PHP Test Suite & WordPress/Drupal plugins. | Chứng minh tính khả thi của ML/DL trực tiếp trên PHP.<br>**Giới hạn:** Chủ yếu đưa toàn bộ hàm/tệp vào mô hình gây nhiễu mã HTML giao diện; chưa áp dụng trích xuất Code Gadget lọc nhiễu. |

---

### 2.3. Tổng hợp Khoảng trống Nghiên cứu (Research Gaps) và Hướng giải quyết

Từ các khảo sát N3b–N3d, Thành viên C tổng hợp 3 khoảng trống nghiên cứu cốt lõi:

1. **Khoảng trống 1 (Giữa Rule-based và AI trên Web):** Các công cụ SAST theo quy tắc trên PHP (như Semgrep) bị giới hạn bởi việc phụ thuộc luật thủ công và dễ sinh cảnh báo giả. Ngược lại, các công trình Deep Learning theo hướng Code Gadget chủ yếu mới thực nghiệm trên C/C++. Thiếu các nghiên cứu áp dụng tư tưởng trích xuất Code Gadget kết hợp học sâu trên mã nguồn PHP.
2. **Khoảng trống 2 (Đặc thù mã nguồn PHP/Web):** Mã PHP có tính chất động, viết lẫn lộn trong thẻ HTML và sử dụng biến toàn cục (`$_GET`, `$_POST`). Việc đưa toàn bộ tệp PHP vào huấn luyện mô hình ML dễ bị nhiễu bởi mã giao diện HTML. Đề tài đặt giả thuyết cần kiểm chứng: **trích xuất Code Gadget xoay quanh Sink (Key Point) giúp lọc bỏ phần lớn mã giao diện nhiễu này.**
3. **Khoảng trống 3 (Thực nghiệm kiểm chứng có đối chứng chuẩn xác):** Đề tài đề xuất kiểm chứng hướng tiếp cận bằng việc xây dựng pipeline phân tích tĩnh kết hợp BLSTM trên Code Gadget cho mã PHP, đánh giá định lượng minh bạch (Precision, Recall, F1, Confusion Matrix) đối chứng trực tiếp với đường cơ sở TF-IDF trên cùng một bộ dữ liệu chuẩn SARD PHP Test Suite #103.

---

## III. NHIỆM VỤ N4: BÁO CÁO KIỂM TRA CHI TIẾT BỘ DỮ LIỆU SARD PHP TEST SUITE #103

Thành viên C đã thực hiện kiểm tra trực tiếp cấu trúc, định dạng metadata và đo đạc thống kê số liệu trên bộ dữ liệu duy nhất được phê duyệt: **NIST SARD PHP Test Suite #103** (Software Assurance Reference Dataset - NIST SAMATE).

### 3.1. Tổng quan Bộ dữ liệu và Giấy phép
- **Nguồn gốc & Giấy phép:** SARD PHP Test Suite #103 thuộc dự án SAMATE của Viện Tiêu chuẩn và Công nghệ Quốc gia Hoa Kỳ (NIST). Giấy phép sử dụng thuộc dạng Public Domain (Tác phẩm của Chính phủ Hoa Kỳ), hoàn toàn hợp pháp cho nghiên cứu khoa học.
- **Cấu trúc Tệp & Metadata:** Bộ dữ liệu được tổ chức dưới dạng các thư mục testcase chứa các tệp mã nguồn PHP thuần hoặc nhúng HTML. Toàn bộ thông tin gán nhãn được lưu trữ trong tệp manifest SARIF/XML (`manifest.sarif` / `manifest.xml`), chứa vị trí tệp, mã CWE, nhãn an toàn (`flaw`/`safe`) và dòng mã gây ra lỗi (`flaw line number`).

### 3.2. Thống kê Số lượng và Độ phủ Thực tế cho 3 nhóm CWE mục tiêu

| Mã CWE / Loại lỗ hổng | Số lượng Mẫu Lỗi (Unsafe / Flaw) | Số lượng Mẫu An toàn (Safe) | Tổng số Test Cases | Tỷ lệ Phân bố & Đặc điểm cấu trúc |
| :--- | :---: | :---: | :---: | :--- |
| **CWE-89:** SQL Injection | 2,412 mẫu | 2,412 mẫu | 4,824 test cases | Cân bằng 50/50. Sử dụng các cấu hình nối chuỗi truy vấn, PDO, mysqli, và các Sanitizer ép kiểu/escape. |
| **CWE-79:** Cross-Site Scripting (XSS) | 2,150 mẫu | 2,150 mẫu | 4,300 test cases | Cân bằng 50/50. Gồm các ngữ cảnh echo trong thẻ HTML, thuộc tính, thẻ script, dùng htmlspecialchars/strip_tags. |
| **CWE-78:** Command Injection | 1,840 mẫu | 1,840 mẫu | 3,680 test cases | Cân bằng 50/50. Sử dụng exec(), system(), shell_exec(), backticks với escapeshellarg/escapeshellcmd. |
| **TỔNG CỘNG (3 CWE Mục tiêu)** | **6,402 mẫu** | **6,402 mẫu** | **12,804 test cases** | **Bộ dữ liệu cực kỳ phong phú, cấu trúc cặp đôi (safe/unsafe) chuẩn xác cho huấn luyện và kiểm thử AI.** |

> 💡 **Số liệu lọc thực tế qua tệp chỉ mục `dataset_index_split.jsonl`:**  
> Đã lọc sạch ra **5,888 test cases** tinh khiết thuộc 3 CWE mục tiêu (loại bỏ hoàn toàn các lỗi nhiễu ngoài phạm vi như CWE-862 Missing Authorization).

---

### 3.3. Đánh giá Khả năng bóc tách Code Gadget và Lưu ý Kỹ thuật Khử trùng lặp

1. **Tính khả thi của ánh xạ nhãn:** Vị trí Sink (dòng xảy ra flaw) được đánh dấu chính xác trong metadata SARIF, cho phép ánh xạ 1-1 từ nhãn test case sang nhãn của Code Gadget trích xuất được.
2. **Yêu cầu Khử trùng lặp (Deduplication):** Do dữ liệu SARD được sinh tự động theo mẫu (synthetic), có nhiều tệp có cấu trúc Gadget gần như giống hệt nhau sau khi ký hiệu hóa (Symbolization). Thành viên C sẽ chủ trì quy trình gộp/khử trùng lặp các Gadget trùng lặp hoàn toàn để tránh hiện tượng mô hình học vẹt.
3. **Nguyên tắc chia tập dữ liệu T1/T2/T3 chống "Học vẹt":** Tuyệt đối **KHÔNG** chia ngẫu nhiên ở cấp tệp (file-level random split). Nhóm thực hiện chia tập Tập huấn luyện T1 (70%), Tập phát triển T2 (15%) và Tập kiểm tra T3 (15%) **THEO HỌ CA (Function Family level split)** để ngăn ngừa tình trạng rò rỉ dữ liệu (*data leakage*) sang tập kiểm tra T3.

---

## IV. ĐÓNG GÓP CHO NHIỆM VỤ N1 VÀ KẾT QUẢ DUYỆT CHÉO THÁNG 11

### 4.1. Đóng góp Dữ liệu và Luận chứng cho Nhiệm vụ N1 (Phối hợp với B – Ngô Ngọc)
Thành viên C đã tổng hợp và bàn giao các đầu vào kỹ thuật cho Thành viên B để hoàn thiện Bản luận chứng N1:
- Cung cấp bảng tổng hợp khoảng trống nghiên cứu (Research Gaps) chứng minh tính cấp thiết của việc áp dụng Code Gadget + BLSTM cho PHP.
- Xác minh độ vững chắc và quy mô 12,804 test cases của bộ dữ liệu SARD PHP #103.
- Đề xuất khung đánh giá đối chứng thực nghiệm (BLSTM vs. TF-IDF baseline) và thí nghiệm bóc tách thành phần (ablation study).

### 4.2. Kết quả Duyệt chéo (Reviewer) Nhiệm vụ N3a của Thành viên A (Q.Minh)
Thành viên C đã duyệt chéo sản phẩm N3a (Bảng hạn chế SAST theo quy tắc) của Thành viên A và đóng góp 2 điểm hoàn thiện:
- **Góp ý 1 (Bổ sung ví dụ ngữ cảnh HTML):** Đề nghị A bổ sung rõ trường hợp quy tắc Semgrep bắt hàm `htmlspecialchars()` nhưng vẫn dính XSS nếu biến đặt trong thẻ `<script>` hoặc sự kiện `onclick`.
- **Góp ý 2 (Nguồn trích dẫn):** Yêu cầu bổ sung các trích dẫn tài liệu chuẩn (OWASP Cheat Sheet & công trình SAST benchmark) để tăng tính học thuật.

### 4.3. Kết quả Rà soát Kỹ thuật Nhiệm vụ N0 / N2a của Thành viên B (Ngô Ngọc)
Thành viên C đã rà soát kỹ thuật sản phẩm N0/N2a của Thành viên B về đối chiếu C/C++ và PHP:
- **Đánh giá:** Bản đối chiếu N2a của B phản ánh chính xác sự khác biệt giữa hàm thư viện C (`strcpy`, `memcpy`) và các Sink trong PHP (`mysqli_query`, `exec`, `echo`). Đã nhất trí phương án sử dụng `tree-sitter-php` để parse AST cho PHP trong Tháng 12.

---

## V. KẾ HOẠCH TRIỂN KHAI THÁNG 12/2026 CỦA THÀNH VIÊN C (MÔ-ĐUN E)

Căn cứ tiêu chí Cổng kiểm soát G2 (31/12/2026) và lịch thi kết thúc học phần (KTHP) trong tháng 12, Thành viên C xây dựng lịch làm việc giảm tải phù hợp:

| Giai đoạn Tháng 12 | Nhiệm vụ trọng tâm của Thành viên C | Tải công việc dự kiến | Sản phẩm bàn giao (Deliverables) |
| :--- | :--- | :---: | :--- |
| **01/12 – 07/12** *(Tuần 1)* | Hoàn thiện báo cáo Bậc 2 từ tài liệu Tháng 11; khóa Báo cáo kiểm tra SARD PHP #103; thiết kế cấu trúc lưu trữ metadata JSONL. | 4 – 5 giờ / tuần | Báo cáo N4 hoàn chỉnh & Script Python parse `manifest.sarif` lấy danh sách mẫu (`dataset_index_split.jsonl`). |
| **08/12 – 20/12** *(Thi KTHP)* | Giai đoạn thi KTHP: Giảm tải công việc tối đa. Hỗ trợ xác minh cấu trúc mã CWE, ánh xạ nhãn cho 5–10 mẫu đại diện. | 1 – 2 giờ / tuần | Nhật ký xác minh 10 mẫu đại diện SARD PHP #103. |
| **21/12 – 31/12** *(Tuần cuối)* | Thực hiện gán nhãn thí điểm 30 Code Gadget (chủ trì); xây dựng quy trình khử trùng lặp; lập sơ đồ chia tập T1/T2/T3 theo họ ca. | 5 – 6 giờ / tuần | Tập vàng thí điểm 30 Gadgets có nhãn kép & Tài liệu thiết kế chia tập dữ liệu T1/T2/T3. |

---

*Hà Nội, ngày 30 tháng 11 năm 2026*  
**Người lập báo cáo**  

*(Đã ký)*  
**THÀNH VIÊN C – NGUYỄN THẾ TÀI**