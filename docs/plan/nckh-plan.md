# KẾ HOẠCH THỰC HIỆN ĐỀ TÀI NCKH

**Đề tài:** Xây dựng hệ thống phát hiện lỗ hổng trên web  
**Nhóm:** A – Q.Minh, B – Ngô Ngọc, C – Thế Tài · **Giảng viên hướng dẫn:** PGS. TS. Lê Trọng Vĩnh  
**Phiên bản:** 3.4 (Chuẩn hóa nhất quán nội bộ & kiểm soát rủi ro kỹ thuật)

---

## 0. Tóm tắt điều hành

1. Đề tài được viết thành các câu hỏi nghiên cứu có thể kiểm chứng (mục 1.2): phần nào của VulDeePecker có thể kế thừa khi chuyển từ C/C++ sang PHP, và việc bổ sung các thành phần phân tích ảnh hưởng thế nào đến khả năng phát hiện lỗ hổng. Nhiệm vụ nghiên cứu phương pháp tập trung làm rõ giả thuyết và điều kiện áp dụng, không khẳng định trước phương pháp của nhóm luôn tốt hơn các phương pháp khác.
2. Phạm vi khóa ở ba CWE: CWE-89 (SQL Injection), CWE-79 (XSS), CWE-78 (Command Injection); bỏ Path Traversal. Ngôn ngữ mục tiêu là PHP. Nhóm chọn SARD – PHP Test Suite #103 làm bộ dữ liệu nghiên cứu duy nhất; trước khi khóa tập dữ liệu phải kiểm tra trực tiếp số lượng và nhãn của từng CWE trong bộ này.
3. Phương pháp: hệ thống kết hợp phân tích tĩnh (Key Point, slicing, Code Gadget) với quy trình học sâu kiểu VulDeePecker (gán nhãn, xóa comment và ký hiệu hóa, vector hóa, BLSTM và đánh giá). Toàn bộ dữ liệu huấn luyện, phát triển và kiểm tra được lấy từ các phân vùng của cùng một bộ SARD PHP #103. Tháng 12 ưu tiên kiểm tra khả thi ở quy mô nhỏ do nhóm có lịch thi KTHP; phần triển khai nặng và tập vàng đầy đủ chuyển sang tháng 01. Kết quả phải được báo cáo trung thực, kể cả khi mô hình không vượt đường cơ sở TF-IDF.
4. Ba thành viên có khối lượng được cân đối theo ma trận nhiệm vụ ở mục 4.1A: mỗi người chủ trì các phần chuyên môn, có người phối hợp và duyệt chéo. Với nhiệm vụ liên ngành, người chủ trì tổng hợp kết quả từ hai thành viên còn lại thay vì tự làm toàn bộ (mục 2 và 4.1A).
5. Thiết kế đánh giá chống học vẹt và rò rỉ nhãn (mục 5): bắt buộc xóa toàn bộ comment và ký hiệu hóa biến/hàm lộ nhãn cho cả đường cơ sở TF-IDF lẫn BLSTM; khử trùng lặp và tách T1/T2/T3 theo trục sinh tổ hợp/họ ca gốc; chỉ fit bộ vector hóa trên T1; dùng tập vàng 100 gadget để kiểm định ánh xạ nhãn tự động (không dùng để train). Đánh giá trên tập kiểm tra giữ kín T3 gồm so sánh công bằng TF-IDF với BLSTM (kèm nhóm ca nhạy cảm trật tự/ngữ cảnh token) và thí nghiệm ablation bóc tách từng thành phần phân tích.

---

## 1. Bài toán, câu hỏi nghiên cứu và phạm vi

### 1.1. Bài toán

Xây dựng hệ thống nhận mã nguồn ứng dụng web, phát hiện và định vị nguy cơ bảo mật (tệp, dòng, loại lỗ hổng), chỉ ra đường đi dữ liệu từ Source đến Sink làm bằng chứng, phân loại ba mức kết luận — có cơ sở (`vulnerable`), đã được xử lý (`sanitized`), cần kiểm tra thêm (`unknown`) — và xuất báo cáo. Luồng xử lý giữ năm bước của bản kế hoạch trước: tiếp nhận mã nguồn, phân tích mã nguồn, phát hiện nguy cơ, phân tích đánh giá, hiển thị và xuất báo cáo.

### 1.2. Câu hỏi nghiên cứu và giả thuyết

| Mã | Câu hỏi nghiên cứu | Giả thuyết cần kiểm chứng | Đo bằng |
| :--- | :--- | :--- | :--- |
| **RQ1** | Phần nào của Key Point – Slicing – Code Gadget từ VulDeePecker có thể kế thừa khi chuyển từ C/C++ sang PHP, phần nào phải điều chỉnh? | Key Point được ánh xạ sang Sink; backward slice truy vết ngược về Source; Code Gadget biểu diễn đường đi dữ liệu. Cần điều chỉnh để nhận diện cấu trúc PHP (`echo`, backtick, `include`), ngữ cảnh HTML, superglobal, mảng và nối chuỗi. Việc mở rộng liên hàm, liên tệp chỉ thực hiện trong giới hạn khả thi của nhóm. | Bảng đối chiếu C/C++ và PHP; tỷ lệ xử lý đúng trên các ca chuẩn trước và sau khi điều chỉnh từng thành phần. |
| **RQ2** | Việc nhận diện Sanitizer và bổ sung control dependency ở mức khả thi ảnh hưởng thế nào đến kết quả phát hiện? | Với mã PHP, một số kiểm tra và Sanitizer có thể phụ thuộc vào nhánh điều kiện. Nhóm kiểm chứng mức cần thiết của control dependency; nếu vượt quá khả năng triển khai thì ghi rõ giới hạn, không xem đây là thành phần bắt buộc của MVP. | Thí nghiệm ablation: bật hoặc tắt từng thành phần khả thi, so sánh Precision, Recall và F1. |
| **RQ3** | Mô hình BLSTM huấn luyện trên Code Gadget của PHP đạt hiệu quả thế nào so với đường cơ sở TF-IDF trên cùng một bộ dữ liệu? | Biểu diễn Code Gadget sau khi xóa toàn bộ comment và ký hiệu hóa tên biến/hàm giữ lại thông tin Source, Sink và Sanitizer cần thiết. Do gadget PHP từ SARD thường ngắn và có tên Sanitizer rõ ràng, TF-IDF (1–2 n-gram + Logistic Regression/SVM) rất dễ đạt điểm ngang hoặc cao hơn BLSTM; cần kiểm chứng thực chất xem BLSTM có học được cấu trúc tuần tự tốt hơn ở các ca mà trật tự/ngữ cảnh token quyết định lỗ hổng hay không. | So sánh đường cơ sở TF-IDF và BLSTM trên cùng cách chia dữ liệu (tách theo họ ca/trục sinh tổ hợp) và cùng đầu vào đã ký hiệu hóa; báo cáo theo từng CWE, tổng thể và phân tích lỗi trên nhóm ca nhạy cảm với trật tự/ngữ cảnh token. |
| **RQ4** | Mức đóng góp của từng thành phần Key Point, slicing, Code Gadget, Sanitizer và mô hình học sâu là bao nhiêu? | Việc bổ sung từng thành phần có cải thiện khả năng định vị Source–Sink và giảm cảnh báo sai trên các ca kiểm thử đã giữ kín hay không? | Precision, Recall, F1 theo từng CWE; so sánh kết quả giữa các cấu hình ablation. |

### 1.3. Phạm vi đề xuất

- **Trong phạm vi:** Phân tích tĩnh cho PHP. Ba nhóm lỗ hổng: CWE-89, CWE-79, CWE-78. Truy vết qua phép gán, nối chuỗi, superglobal, hàm do người dùng định nghĩa và `include` tĩnh trong giới hạn khả thi. Nhận diện Sanitizer và ngữ cảnh HTML cho XSS. Mô hình học sâu kiểu VulDeePecker trên Code Gadget (gán nhãn, xóa comment và ký hiệu hóa, vector hóa, BLSTM), huấn luyện và đánh giá trên các phân vùng của duy nhất SARD PHP #103. CLI, báo cáo JSON và HTML.

### 1.4. Khung luận chứng cho việc chọn hướng

Tháng 11 hoàn thiện đoạn luận chứng bằng dẫn chứng cụ thể. Không triển khai hoặc so sánh DAST do nhóm không có đủ tài nguyên để dựng và vận hành ứng dụng động. Khung luận chứng gồm các ý:

- **Phân tích tĩnh theo quy tắc:** độ phủ biến thể phụ thuộc vào quy tắc được xây dựng; có thể bỏ sót đường đi dữ liệu hoặc cảnh báo sai khi Sanitizer và ngữ cảnh chưa được mô hình hóa đầy đủ. Đây là hạn chế cần minh họa bằng ví dụ, không kết luận mọi công cụ theo quy tắc đều kém.
- **Các công cụ phân tích tĩnh và công trình học máy hiện có:** khảo sát tài liệu, phạm vi hỗ trợ PHP, cách biểu diễn mã, dữ liệu và giới hạn đã được công bố. Mục tiêu là xác định khoảng trống cụ thể mà đề tài có thể kiểm chứng; không tổ chức thí nghiệm đối chứng bắt buộc với công cụ bên ngoài và không đưa DAST vào phạm vi.
- **Hướng kế thừa VulDeePecker:** Key Point và slicing tập trung vào vùng mã liên quan đến Sink, Code Gadget giữ lại ngữ cảnh luồng dữ liệu để mô hình học. Đây là giả thuyết có tiềm năng giảm nhiễu so với biểu diễn toàn bộ chương trình, nhưng có chi phí parser, truy vết và phụ thuộc chất lượng nhãn. Nhóm phải nêu cả ưu điểm, điều kiện không hiệu quả và kiểm chứng bằng ca chuẩn, TF-IDF/BLSTM và ablation (RQ1 đến RQ4).

---

## 2. Mô hình tổ chức nhóm

### 2.1. Nguyên tắc

Bản trước chia ba người theo ba mảng nghiên cứu nên dễ thành "mỗi người một đảo". Bản này chia theo hai chiều cùng lúc để khối lượng ngang nhau và mỗi người chạm vào toàn bộ hệ thống:

- **Mô-đun lõi (chiều ngang):** người chủ trì cài đặt và duy trì một mô-đun dùng chung cho cả ba CWE.
- **Chuyên đề CWE (chiều dọc):** người chủ trì một CWE từ đầu đến cuối: bảng tri thức Source – Sink – Sanitizer, bộ ca chuẩn, lát cắt dữ liệu, phân tích lỗi và chương tương ứng trong báo cáo.

| Thành viên | Mô-đun lõi (xuyên suốt) | Chuyên đề CWE (xuyên suốt) | Được duyệt bởi* |
| :--- | :--- | :--- | :--- |
| **A – Q.Minh** | K – Key Point và Quy tắc: tệp quy tắc, bộ tìm Sink, Sanitizer, nhận diện ngữ cảnh HTML, xóa comment & ký hiệu hóa | CWE-79 XSS (HTML, template, thuộc tính sự kiện, thẻ `script`) | B |
| **B – Ngô Ngọc** | S – Phân tích và Truy vết: parser (`tree-sitter-php`), def-use, backward và forward slice, sinh Code Gadget | CWE-89 SQL Injection (nối chuỗi, truy vấn tham số hóa) | C |
| **C – Thế Tài** | E – Dữ liệu, Mô hình và Đánh giá: tập dữ liệu, gán nhãn, mô hình, chỉ số, thí nghiệm ablation; CLI và báo cáo | CWE-78 Command Injection | A |

*\*Quy ước áp dụng vòng duyệt chéo:* Tháng 11 (giai đoạn nghiên cứu lý thuyết) ưu tiên duyệt theo chuyên môn nội dung (ví dụ: C duyệt N3a, A/C duyệt N2a, A duyệt N2b-SQLi). Từ giai đoạn thiết kế kỹ thuật và lập trình (tháng 12 trở đi), áp dụng chặt vòng duyệt chéo `A → C → B → A` (B duyệt A, C duyệt B, A duyệt C).

### 2.2. Vì sao cách chia này tạo liên kết thật

- **Bộ ca chuẩn của mỗi người là đầu vào chung.** A cung cấp phân tích N0, Key Point/Sink và ví dụ ngữ cảnh HTML; B phụ trách đối chiếu C/C++–PHP, SQLi và tổng hợp luận chứng lựa chọn phương pháp; C kiểm tra cấu trúc/metadata dữ liệu và khảo sát công cụ, công trình học máy. Không thành viên nào tự xác nhận nhãn SQLi nếu chưa đối chiếu metadata và mẫu gốc cùng người phụ trách dữ liệu.
- **Duyệt chéo theo vòng:** B duyệt A, C duyệt B, A duyệt C (áp dụng chặt từ giai đoạn code tháng 12; tháng 11 ưu tiên duyệt theo chuyên môn nội dung). Mỗi sản phẩm gồm một bản một trang và ví dụ chạy được; người duyệt kiểm tra ví dụ và nêu ít nhất hai điểm chưa rõ.
- **Giải thích chéo (teach-back):** ở buổi họp duyệt, chính người duyệt trình bày phần mình duyệt trong 8 phút, người sở hữu chỉnh lại. Ai chưa giải thích được tức là chưa đạt chuẩn "hiểu hệ thống".
- **Kiểm tra hiểu hệ thống cuối tháng:** mỗi người trả lời ba câu hỏi bốc thăm về phần của người khác (15 phút).
- **Vai trò luân phiên hằng tháng:** Điều phối (liên lạc thầy, chủ trì họp), Tổng hợp (ráp tài liệu và báo cáo), Thư ký kho tài liệu (biên bản, quản lý repo, nhánh và Pull Request). Tháng 11: A điều phối, B tổng hợp, C thư ký; tháng sau xoay vòng.
- **Cân tải:** tháng 11 dự kiến khoảng 14–15 giờ/người trong 17 ngày. Tháng 12 có thi KTHP nên giới hạn mục tiêu khoảng 4–6 giờ/người/tuần trong tuần không thi và 1–2 giờ/tuần trong tuần thi; ưu tiên việc đọc, kiểm tra mẫu nhỏ và hoàn thiện tài liệu, không giao đồng thời nhiều hạng mục lập trình nặng. Cuối tháng đối chiếu giờ thực tế và chuyển việc nếu một người lệch quá 20% so với trung bình.
- **Báo cáo cuối:** mỗi người viết chương mô-đun lõi và chương CWE của mình; cả nhóm cùng viết mở đầu, thực nghiệm tổng hợp, hạn chế và kết luận.

### 2.3. Quy tắc làm việc kỹ thuật và các ràng buộc kiến trúc

Prototype hiện có trong nhóm được xây dựng bằng Python/tree-sitter trên mã C/C++, gồm các mô-đun `keypoint.py`, `slicer.py` và `gadget.py`; đây là nền tham khảo để đối chiếu, chưa được xem là parser hoặc pipeline PHP hoàn chỉnh. Trong tháng 12, nhóm phải kiểm tra khả năng tái sử dụng và điều chỉnh từng mô-đun cho PHP trước khi xác nhận phạm vi triển khai. Giữ cách làm đã chạy tốt ở đợt VulDeePecker: hợp đồng dữ liệu riêng (`contracts/`), test chuẩn và thư mục ca chuẩn; mỗi người chỉ sửa file của mình; mọi thay đổi hợp đồng dữ liệu hoặc ca chuẩn qua Pull Request và cần cả ba người đồng ý; quy tắc phát hiện là dữ liệu cấu hình (YAML hoặc JSON) tách khỏi mã, để A và B làm song song. Nhóm lập repo mới cho pipeline PHP tách biệt khỏi prototype C/C++ cũ (prototype C/C++ chỉ giữ lại để tham khảo đối chiếu).

- **Phiên bản Python:** Chốt sử dụng Python 3.11 hoặc 3.12 trong `pyproject.toml` ngay từ đầu tháng 12 để đảm bảo tương thích ổn định với PyTorch, gensim (Word2Vec) và wheel của `tree-sitter-php`, tránh mất thời gian xử lý lỗi môi trường.
- **Parser PHP và ngữ cảnh HTML (phối hợp A–B):** Thư viện `tree-sitter-php` có hai grammar là `php` (hỗ trợ trộn HTML `<?php ... ?>`) và `php_only`. Trục B bắt buộc dùng grammar `php`. Do `tree-sitter-php` coi phần HTML bên ngoài thẻ PHP chỉ là node `text` thô (không parse cây DOM HTML), trục A xây dựng bộ phân tích ngữ cảnh HTML nhẹ trên vùng `text` bao quanh `echo`/`print` (phân biệt `body`, `attribute` có nháy, `attribute` không nháy, `<script>`, `URL`). A và B thống nhất định dạng dữ liệu đầu vào/ra phần này ngay khi chốt hợp đồng tháng 12.
- **Hợp đồng Finding và kiến trúc kết luận 3 mức:** Hợp đồng Finding gồm: tệp, dòng của Sink, loại lỗ hổng, Sink, Source, trace (dãy câu lệnh có trường tệp), danh sách Sanitizer gặp trên đường, kết luận ba mức (`vulnerable`, `sanitized`, `unknown`). Chốt rõ trong `contracts/` rằng tầng phân tích tĩnh (`K + S`) lọc ra các ca `unknown` (include động, hàm chưa định nghĩa) ngay ở đầu ra truy vết; chỉ đưa các gadget truy vết đầy đủ vào mô hình phân loại nhị phân (`vulnerable` / `sanitized`) hoặc tầng kết hợp.

---

## 3. Kế hoạch tổng thể theo tháng

Mỗi tháng kết thúc bằng một cổng kiểm soát (G) có tiêu chí rõ. Kế hoạch tuần chi tiết của tháng sau chỉ được lập sau khi cổng của tháng trước được đánh giá, nên mục "điểm ứng biến" bên dưới nêu sẵn nhánh rẽ theo kết quả.

| Tháng | Giai đoạn | Mục tiêu | Cổng kiểm soát |
| :--- | :--- | :--- | :--- |
| **11/2026** | Nền tảng nghiên cứu, trả lời yêu cầu của thầy và phần mở rộng nhóm | Hoàn thành N2a, N2b, N3a–N3d và N4 theo yêu cầu thầy; bổ sung N0 giải thích lựa chọn VulDeePecker trong bài toán C làm tiền đề cho Web và N1 tổng hợp cơ sở phương pháp; nhóm quản lý riêng nhánh quy trình gán nhãn và các bước sau Code Gadget. | G1 (30/11) |
| **12/2026** | Kiểm tra khả thi và chốt nền tảng kỹ thuật | Theo yêu cầu nghiên cứu: xác minh độ phủ/cấu trúc SARD PHP #103 (gồm trục sinh tổ hợp) và khả năng đọc PHP (grammar `php`)/sinh gadget trên mẫu nhỏ. Phần nhóm tự bổ sung: thử quy trình gán nhãn quy mô nhỏ (30 gadget), chuẩn bị xóa comment/symbolization/vector hóa; do thi KTHP, chưa yêu cầu huấn luyện hoàn chỉnh. | G2 (cuối 12) |
| **01/2027** | Lõi phân tích và đường cơ sở | MVP-lite ưu tiên SQLi; hoàn thiện parser, ngữ cảnh HTML nhẹ và sinh Code Gadget cho phạm vi đã chốt; hoàn tất tập vàng 100 gadget để kiểm định ánh xạ nhãn tự động; huấn luyện TF-IDF và BLSTM bước đầu trên T1 đã ánh xạ tự động; mở rộng XSS sau khi pipeline SQLi ổn định. | G3 (cuối 01) |
| **02/2027** | Tích hợp MVP và mở rộng | MVP chạy từ thư mục đến báo cáo; bổ sung Command Injection, Sanitizer và truy vết liên hàm/include tĩnh trong phạm vi khả thi; tích hợp mô hình cho cả ba CWE vào pipeline phát hiện. | G4 (cuối 02) |
| **03/2027** | Đánh giá thực nghiệm | Đóng băng quy tắc và mô hình; đánh giá trên tập kiểm tra giữ kín T3 thuộc SARD PHP #103; so sánh TF-IDF với BLSTM (kèm nhóm ca nhạy cảm ngữ cảnh/trật tự token) và bóc tách thành phần (ablation). | G5 (cuối 03) |
| **04/2027** | Hoàn thiện và đóng gói | Báo cáo, tài liệu, gói cài đặt, slide, diễn tập bảo vệ. | G6 (cuối 04) |
| **Đầu 05/2027** | Rà soát, xem xét hoàn thiện | Sửa theo nhận xét, nộp hồ sơ, chuẩn bị bảo vệ `[CẦN XÁC NHẬN hạn nộp]`. | Nộp hồ sơ |

### Tháng 12/2026: kiểm tra khả thi và chốt nền tảng (điều chỉnh theo lịch thi KTHP)

- **Giai đoạn 01–07/12:** hoàn thiện báo cáo Bậc 2 từ tài liệu tháng 11 và rà soát các quyết định G1; chốt Python 3.11/3.12 trong `pyproject.toml`. A chuẩn hóa bảng Key Point/Source–Sink–Sanitizer; B hoàn thiện bảng đối chiếu C/C++–PHP và luận chứng lựa chọn phương pháp; C hoàn thiện báo cáo kiểm tra sơ bộ SARD PHP #103. Mỗi người ưu tiên phần viết và rà soát, không mở thêm hạng mục code lớn.
- **Giai đoạn thi KTHP (dự kiến 08–20/12, điều chỉnh theo lịch thi thực tế):** chỉ làm việc nhẹ, tối đa khoảng 1–2 giờ/người/tuần. A rà soát 5–10 mẫu Key Point/Sink; B kiểm tra 5–10 mẫu SQLi và ghi lỗi/điểm bất thường trong nhãn hoặc metadata; C hỗ trợ xác minh cấu trúc, mã CWE và cách ánh xạ nhãn test case. Không đặt hạn tích hợp parser hoặc huấn luyện mô hình trong giai đoạn này.
- **Giai đoạn 21–31/12:** A hoàn thiện quy tắc Key Point/Sanitizer v0, thiết kế bộ phân tích ngữ cảnh HTML nhẹ và thống nhất dữ liệu đầu vào/ra vùng HTML `text` với B; B chạy thử `tree-sitter-php` (bắt buộc grammar `php`) và slicing trên một tập nhỏ ưu tiên SQLi, ghi rõ phần prototype C/C++ có thể tái sử dụng và phần phải viết lại cho PHP; C khóa báo cáo độ phủ, kiểm tra các trục sinh tổ hợp (Source × Sanitizer × Sink), đánh giá mức giảm số lượng unique gadget sau xóa comment/ký hiệu hóa/khử trùng lặp và đề xuất cách chia T1/T2/T3 không rò rỉ biến thể gần giống nhau. Cả nhóm cùng gán nhãn thí điểm 30 gadget, không ép hoàn tất 100 gadget trong tháng thi.
- **Sản phẩm tháng 12:** hợp đồng Finding (chốt rõ luồng lọc `unknown` ở tầng tĩnh `K + S`) và định dạng JSONL bản nháp; báo cáo độ phủ/nhãn và trục tổ hợp SARD PHP #103; kết quả kiểm tra parser trên mẫu nhỏ; quy tắc gán nhãn v1 và tập vàng thí điểm 30 gadget; kế hoạch chia T1/T2/T3 theo họ ca; thiết kế thực nghiệm TF-IDF/BLSTM. Khối lượng mục tiêu khoảng 4–6 giờ/người/tuần ngoài tuần thi và 1–2 giờ trong tuần thi.
- **Tiêu chí G2 (31/12):** xác định được SARD PHP #103 có những CWE nào và số lượng thực tế sau khi thống kê; có kiểm tra thủ công mẫu đại diện, không suy diễn nhãn khi metadata không đủ; parser (grammar `php`) đọc được một số mẫu PHP đại diện và xuất được trace/gadget thử nghiệm; có 30 gadget thí điểm được hai người gán độc lập; có thiết kế chia dữ liệu chống rò rỉ và kế hoạch triển khai tháng 01. S1: kiểm tra độ phủ/nhãn dataset; S2: kiểm tra parser và trích xuất gadget trên mẫu PHP; S3: kiểm tra ánh xạ nhãn test case sang gadget, trùng lặp và xung đột nhãn. G2 không yêu cầu hoàn thiện parser, sinh gadget toàn bộ dataset, tập vàng 100 mẫu hoặc huấn luyện BLSTM hoàn chỉnh.
- **Điểm ứng biến:** nếu lịch thi dày hơn dự kiến, ưu tiên ba việc bắt buộc: kiểm tra độ phủ/nhãn dataset, kiểm tra parser trên mẫu nhỏ và hoàn thiện hợp đồng Finding; chuyển tập vàng 100 gadget, sinh gadget diện rộng và chạy TF-IDF sang tháng 01. Nếu SARD PHP #103 thiếu dữ liệu hoặc không ánh xạ được nhãn cho một CWE, báo cáo rõ và xin ý kiến thầy, không tự ý ghép nguồn thứ hai. Môi trường được chốt cứng ở Python 3.11 hoặc 3.12 trong `pyproject.toml`; nếu phát sinh lỗi wheel `tree-sitter-php` cục bộ thì kiểm tra phiên bản compiler/wheel tương ứng hoặc cân nhắc parser PHP khác trước khi sang tháng 01.

### Tháng 01/2027: hoàn thiện lõi phân tích và đường cơ sở

- **Trục A:** hoàn thiện bộ tìm Sink đọc quy tắc; triển khai bộ phân tích ngữ cảnh HTML nhẹ trên vùng `text` bao quanh `echo`/`print` cho XSS; Sanitizer v1; mô-đun xóa toàn bộ comment và ký hiệu hóa tên biến/hàm dùng chung cho cả TF-IDF và BLSTM; phối hợp rà soát các trường hợp SQLi/CmdI mà quy tắc chưa phân loại được.
- **Trục B:** hoàn thiện parser PHP (grammar `php`), truy vết trong một hàm và một tệp; xử lý Source từ superglobal, mảng, nối chuỗi và nội suy chuỗi; sinh Code Gadget có thứ tự xác định và gắn nhãn `unknown` ngay ở tầng tĩnh cho các ca không truy vết hết được. Ưu tiên SQLi làm luồng đầu tiên, phát hành bản tối giản giữa tháng để A và C tích hợp/kiểm thử.
- **Trục C:** hoàn thiện khử trùng lặp sau ký hiệu hóa và chia T1/T2/T3 theo họ ca/trục sinh tổ hợp; chủ trì tập vàng 100 gadget (A, B cùng gán độc lập, đo độ đồng thuận và Cohen's kappa) với vai trò kiểm định chất lượng quy trình ánh xạ nhãn tự động từ metadata SARD sang Code Gadget (không dùng 100 mẫu này để train BLSTM); sau khi kiểm chứng đạt chuẩn, dùng T1 đã ánh xạ tự động để huấn luyện TF-IDF (1–2 n-gram) và BLSTM bước đầu trên cùng phân vùng; ghép Finding và CLI cơ bản.
- **Tiêu chí G3:** pipeline MVP-lite chạy được trên mẫu PHP thuộc tập phát triển, ưu tiên SQLi; có Code Gadget đã xóa comment/ký hiệu hóa và nhãn đã kiểm định; có số liệu đầu tiên của TF-IDF và BLSTM hoặc có giải thích kỹ thuật nếu chưa đủ điều kiện huấn luyện; có danh sách lỗi và giới hạn parser.
- **Điểm ứng biến:** nếu phần việc bị dồn từ tháng 12 khiến tiến độ trễ, ưu tiên SQLi end-to-end trước, sau đó XSS; CmdI giữ ở mức bộ ca chuẩn và quy tắc cơ bản để tích hợp tháng 02. Không mở rộng liên hàm/liên tệp nếu parser một hàm/một tệp chưa ổn định.

### Tháng 02/2027: tích hợp MVP và mở rộng

Kế hoạch chia tháng thành ba đoạn: 01 đến 03/02 đóng băng giao diện và dọn nợ kỹ thuật; 04 đến 14/02 nghỉ hoặc chỉ làm việc nhẹ (đọc, viết phần cơ sở lý thuyết); từ 15/02 tích hợp.

- **Trục A:** quy tắc và Sanitizer cho CWE-78; phân tích cảnh báo sai lần đầu.
- **Trục B:** truy vết qua hàm do người dùng định nghĩa và `include` tĩnh; chỉ triển khai control dependency tối thiểu nếu kết quả G2/G3 cho thấy cần thiết và đủ nguồn lực.
- **Trục C:** tích hợp từ thư mục mã nguồn đến báo cáo JSON và HTML; tinh chỉnh và huấn luyện mô hình cho cả ba CWE; ghép mô hình nhị phân (`vulnerable`/`sanitized`) sau tầng lọc `unknown` vào pipeline phát hiện.
- **Tiêu chí G4:** MVP chạy end-to-end; ba CWE có ca kiểm thử đạt; có người ngoài nhóm thử chạy.
- **Điểm ứng biến:** nếu tích hợp trễ quá một tuần, ưu tiên pipeline, quy tắc, TF-IDF và BLSTM; control dependency nâng cao và giao diện mở rộng được đưa vào hạn chế nếu không đủ thời gian.

### Tháng 03/2027: đánh giá thực nghiệm

- **Tuần 1 (đầu tháng):** đóng băng quy tắc và mô hình. Sau mốc này chỉ sửa lỗi, không chỉnh để cải thiện số liệu.
- **Cấu hình so sánh:** đường cơ sở TF-IDF (1–2 n-gram + Logistic Regression/SVM); mô hình học sâu BLSTM; cấu hình kết hợp nếu đã tích hợp ổn định. Bóc tách thành phần bằng ablation: bỏ Sanitizer, bỏ nhận diện ngữ cảnh HTML, bỏ bước slicing (so với cả hàm), hoặc so sánh mức ký hiệu hóa sau khi đã ẩn danh biến lộ nhãn (không chạy ablation giữ nguyên tên biến gốc như `$tainted`/`$sanitized` của SARD #103 để tránh F1 cao giả tạo).
- **Trục A:** phân tích cảnh báo sai và bỏ sót theo loại; thiết kế và phân tích nhóm ca thử nhạy cảm với trật tự/ngữ cảnh token (ví dụ: Sanitizer đặt sai ngữ cảnh HTML, hoặc Sanitizer áp dụng lên biến khác trước khi nối vào Sink) để trả lời thực chất RQ3; chỉ cập nhật quy tắc dựa trên tập phát triển T2 trước khi đóng băng.
- **Trục B:** đo độ phủ truy vết, hiệu năng; lập danh sách hạn chế còn lại.
- **Trục C:** chạy đánh giá duy nhất một lần trên tập kiểm tra giữ kín T3 thuộc SARD PHP #103, thống kê và lập bảng số liệu.
- **Chuyên đề CWE:** mỗi người viết phần kết quả và thảo luận của CWE mình.
- **Tiêu chí G5:** bảng số liệu cuối trên tập kiểm tra giữ kín; danh sách hạn chế; chốt phạm vi sản phẩm.
- **Điểm ứng biến:** nếu kết quả BLSTM thấp hơn TF-IDF, kiểm tra nhãn, rò rỉ/trùng lặp, độ dài gadget và biểu diễn trước; không điều chỉnh mô hình theo tập kiểm tra T3, báo cáo trung thực kèm phân tích.

### Tháng 04/2027 và đầu tháng 05/2027: hoàn thiện, đóng gói, dự phòng

- Rà soát mã nguồn, sửa lỗi, hoàn thiện thông báo lỗi và cấu hình.
- Đóng gói và hướng dẫn cài đặt; một người ngoài nhóm cài và chạy lại được là điều kiện của G6.
- Hoàn thiện báo cáo NCKH, slide, kịch bản trình diễn; mỗi người viết ba phần như mục 2.2.
- Diễn tập bảo vệ ít nhất hai lần, trong đó mỗi thành viên phải trả lời được câu hỏi về mọi phần của hệ thống.
- Nếu có hội nghị sinh viên NCKH cấp khoa hoặc trường, dùng đầu tháng 05 để rút gọn thành bài báo ngắn hoặc poster `[CẦN XÁC NHẬN]`.

---

## 4. Kế hoạch chi tiết tháng 11/2026 (14/11 đến 30/11)

### 4.1. Hiện trạng và nguyên tắc

Thời gian thực hiện: 14/11 đến 30/11/2026 và họp đánh giá G1 ngày 30/11. Tháng 11 tập trung hoàn thành các nhóm câu hỏi thầy giao (hạn chế phương pháp Web, khả năng chuyển từ C/C++ sang Web, Key Point HTML/XSS/SQLi và kiểm tra dataset); song song, nhóm tự bổ sung nghiên cứu lý do VulDeePecker được lựa chọn trong bối cảnh mã nguồn C, cùng quy trình gán nhãn và các bước sau Code Gadget để phát triển bài báo.

### 4.1A. Nhiệm vụ thầy giao và nhiệm vụ nhóm tự bổ sung (phân biệt hai luồng công việc)

Các nhiệm vụ nghiên cứu trong tháng 11 được chia thành hai luồng rõ ràng. Luồng thứ nhất là các câu hỏi nghiên cứu và nội dung thầy giao: (1) hạn chế của phương pháp phân tích tĩnh theo quy tắc trên Web; (2) khảo sát công cụ SAST và các nghiên cứu học máy/học sâu phát hiện lỗ hổng Web; (3) khả năng kế thừa phương pháp từ C/C++ sang PHP/Web; (4) xác định Key Point, Source, Sink và Sanitizer cho XSS, SQLi; (5) kiểm tra bộ dữ liệu SARD PHP #103. Luồng thứ hai là nghiên cứu bổ sung của nhóm: phân tích vì sao bài báo VulDeePecker lựa chọn hướng tiếp cận của mình trong bài toán mã nguồn C (N0), sau đó dùng kết quả này cùng các kết quả nghiên cứu được giao để tổng hợp cơ sở cân nhắc phương pháp cho PHP/Web (N1). Việc triển khai các bước kỹ thuật còn lại trên C mà nhóm đang thực hiện, gán nhãn Code Gadget, ký hiệu hóa, vector hóa, huấn luyện/đánh giá và kiểm chứng Control Dependency thuộc nhánh phát triển bài báo/pipeline riêng; không đưa vào lịch công việc, khối lượng hoặc sản phẩm nghiên cứu tháng 11 trong kế hoạch này.

| Nhiệm vụ | Câu hỏi định hướng | Nội dung thực hiện | Chủ trì | Phối hợp | Duyệt | Sản phẩm |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **N1. Cơ sở lựa chọn phương pháp cho bài toán Web/PHP (tổng hợp của nhóm)** | Vì sao nhóm có cơ sở để thử điều chỉnh hướng tiếp cận VulDeePecker sang PHP/Web, và những điều kiện/giới hạn nào cần kiểm chứng? | B tổng hợp N0, N2a, N2b, N3a–N3d và N4. Làm rõ: lý do VulDeePecker được chọn trong bài toán C; phần nào có thể kế thừa; hạn chế của SAST và nghiên cứu hiện có; khác biệt của PHP/Web; điều kiện có thể khiến hướng này không hiệu quả. Không kết luận trước rằng phương pháp tốt hơn các hướng khác. | B – Ngọc (tổng hợp) | A cung cấp N0, N3a và N2b-XSS; C cung cấp N3b–N3d và N4; B chủ trì N2a, N2b-SQLi và tổng hợp N1 | C | Bản luận chứng lựa chọn hướng nghiên cứu cho PHP/Web, có nguồn, giả thuyết, điều kiện thất bại và cách kiểm chứng |
| **N0. Vì sao VulDeePecker được lựa chọn cho bài toán mã nguồn C?** | Trong bối cảnh phát hiện lỗ hổng mã nguồn C, bài báo VulDeePecker giải quyết vấn đề gì, khác biệt ra sao so với các hướng được đề cập và căn cứ nào giải thích lựa chọn Key Point, slicing, Code Gadget và BLSTM? | A đọc và phân tích bài báo gốc: bài toán C, các hướng/phương pháp được chính bài báo đề cập hoặc đối chiếu, cách biểu diễn, Code Gadget, mô hình, thực nghiệm và giới hạn. Phân biệt bằng chứng thực nghiệm của bài báo với nhận định của nhóm; không khẳng định phương pháp vượt trội mọi công cụ hay mô hình. B rà soát kỹ thuật và liên hệ với N2a/N1; C góp ý phạm vi tài liệu nếu cần. Không triển khai các bước kỹ thuật VulDeePecker trên C. | A – Q.Minh | B rà soát kỹ thuật; C góp ý phạm vi tài liệu | B/C | Bảng phân tích bài báo: bài toán C, phương pháp được đề cập/đối chiếu, căn cứ lựa chọn, bằng chứng và giới hạn |
| **N2a. Khả năng kế thừa từ C/C++ sang PHP/Web (yêu cầu thầy)** | Những thành phần nào của phương pháp phân tích mã C/C++ có thể kế thừa khi chuyển sang PHP/Web, thành phần nào phải điều chỉnh? | B đối chiếu đặc điểm C/C++ và PHP; phân tích khả năng kế thừa ý tưởng Key Point, data dependency, slicing và Code Gadget ở mức khái niệm; chỉ rõ phần phải thay như parser/grammar, Source từ superglobal, Sink theo API PHP, HTML context, `include` và hàm động. Đối chiếu prototype hiện có ở mức tài liệu, không triển khai parser PHP hay slicing trong tháng 11. A cung cấp ví dụ; C rà soát đặc trưng PHP. | B – Ngọc | A cung cấp ví dụ kỹ thuật; C rà soát PHP | A/C | Bảng đối chiếu C/C++–PHP: kế thừa, cần điều chỉnh, không áp dụng; ví dụ minh họa |
| **N2b. Key Point, Source, Sink và Sanitizer cho XSS/SQLi (yêu cầu thầy)** | Key Point và các thành phần Source–Sink–Sanitizer của XSS và SQLi được xác định như thế nào trong mã PHP? | A chủ trì XSS/HTML: `echo`, `print`, template và ngữ cảnh body/attribute/script/URL; xác định Source, Sink, Sanitizer theo ngữ cảnh. B chủ trì SQLi: nguồn dữ liệu, hàm truy vấn, nối chuỗi, truy vấn tham số hóa và Sanitizer phù hợp. Mỗi người đưa ví dụ không an toàn/an toàn và trường hợp chưa đủ căn cứ. C rà soát ví dụ PHP khi cần. | A – Q.Minh (XSS); B – Ngọc (SQLi) | B duyệt XSS; A duyệt SQLi; C rà soát ví dụ PHP | A/B | Hai bảng tri thức XSS và SQLi gồm Key Point, Source, Sink, Sanitizer và ví dụ PHP |
| **N3a. Hạn chế của SAST theo quy tắc trên Web (yêu cầu thầy)** | Các phương pháp SAST dựa trên quy tắc có những hạn chế nào liên quan đến phát hiện XSS/SQLi/CmdI trong PHP? | A khảo sát hạn chế của quy tắc/pattern, độ phụ thuộc vào quy tắc được xây dựng, biến thể Source/Sink, Sanitizer theo ngữ cảnh, luồng liên hàm/tệp và false positive/false negative. Mỗi luận điểm cần nguồn và ví dụ; không khái quát rằng mọi công cụ rule-based đều kém. | A – Q.Minh | C rà soát nguồn và phạm vi; B góp ý ví dụ SQLi | C | Bảng hạn chế SAST theo quy tắc, nguồn tham khảo và ví dụ PHP |
| **N3b–N3d. Công cụ SAST và nghiên cứu ML/DL trên Web (yêu cầu thầy)** | Công cụ và nghiên cứu hiện có xử lý mã Web/PHP như thế nào, có phạm vi và hạn chế gì? | C khảo sát công cụ SAST, nghiên cứu học máy/học sâu và các hướng phát hiện lỗ hổng Web; ghi rõ ngôn ngữ hỗ trợ, cách phân tích/biểu diễn, loại lỗ hổng, dữ liệu đánh giá và giới hạn được công bố. Tổng hợp khoảng trống có liên quan trực tiếp đến đề tài. Không cài đặt hàng loạt, benchmark hoặc triển khai DAST. | C – Thế Tài | A rà soát nội dung SAST; B rà soát liên hệ với N0/N2a | A/B | Bảng tổng hợp công cụ/nghiên cứu, phạm vi, ưu điểm, hạn chế và khoảng trống |
| **N4. Kiểm tra bộ dữ liệu chuẩn SARD PHP #103 (yêu cầu thầy)** | SARD PHP #103 có cấu trúc, metadata và độ phủ phù hợp với ba CWE mục tiêu hay không? | C kiểm tra cấu trúc, metadata, giấy phép, số lượng và độ phủ thực tế của CWE-89/79/78; mở mẫu đại diện. B rà soát chéo mẫu SQLi; A rà soát mẫu XSS. Chỉ ghi số liệu đã thống kê trực tiếp, không suy diễn nhãn và không bổ sung nguồn dữ liệu thứ hai. | C – Thế Tài | B rà soát SQLi; A rà soát XSS | A/B | Báo cáo kiểm tra dataset, bảng độ phủ/metadata và danh sách mẫu cần xác minh |
| **Ngoài phạm vi tháng 11 – nhánh phát triển bài báo/pipeline** | Các bước kỹ thuật còn lại của VulDeePecker trên C; gán nhãn Code Gadget; symbolization, vectorization, training/evaluation và kiểm chứng Control Dependency. | Nhóm tiếp tục quản lý theo kế hoạch kỹ thuật riêng. Không đưa các bước đang triển khai trên C vào nhiệm vụ tháng 11; không tổ chức đợt gán nhãn Code Gadget trong lịch tháng 11; không tính vào sản phẩm hoặc khối lượng tháng 11 của kế hoạch nghiên cứu này. | Nhóm tự phân công ngoài kế hoạch tháng 11 | Theo kế hoạch kỹ thuật riêng | — | Không có sản phẩm bàn giao trong gói nghiên cứu tháng 11 |

#### Tóm tắt vai trò từng thành viên trong tháng 11

| Thành viên | Chủ trì | Phối hợp | Duyệt |
| :--- | :--- | :--- | :--- |
| **A – Q.Minh** | N0 (lý do lựa chọn VulDeePecker trên C); N3a (hạn chế SAST theo quy tắc); N2b-XSS/HTML (Key Point, Source, Sink, Sanitizer) | Cung cấp đầu vào N0 và ví dụ XSS/Sanitizer cho N1; rà soát N2a và N2b-SQLi; phối hợp rà soát N3b–N3d/N4; tiếp nhận phản biện N0 | B duyệt N0, N2b-XSS; C duyệt N3a |
| **B – Ngọc** | N1 (tổng hợp cơ sở lựa chọn hướng Web/PHP); N2a (C/C++–PHP); N2b-SQLi | Rà soát kỹ thuật N0; cung cấp ví dụ SQLi cho N3a; tiếp nhận N0, N3a, N3b–N3d và N4; tổng hợp luận chứng, giả thuyết, giới hạn và cách kiểm chứng | A/C duyệt N2a (A duyệt kỹ thuật, C rà soát đặc trưng PHP); A duyệt N2b-SQLi; C rà soát N1 |
| **C – Thế Tài** | N3b–N3d (công cụ SAST, nghiên cứu ML/DL Web); N4 (SARD PHP #103) | Cung cấp kết quả khảo sát và dataset cho N1; rà soát ví dụ PHP; góp ý N0 khi cần; kiểm tra chéo metadata SQLi/XSS cùng B/A | A/B duyệt N3b–N3d; A/B duyệt N4 |

- **Liên kết giữa các nhiệm vụ:** N3a–N3d khảo sát hạn chế của SAST theo quy tắc, công cụ và nghiên cứu học máy/học sâu trên Web. N2a và N2b làm rõ khả năng chuyển phương pháp từ C/C++ sang PHP và đặc trưng Key Point, Source, Sink, Sanitizer của XSS/SQLi. N4 kiểm tra bộ dữ liệu SARD PHP #103. N0 là nghiên cứu bổ sung của nhóm: phân tích căn cứ bài báo VulDeePecker lựa chọn phương pháp cho mã nguồn C. N1 do B tổng hợp từ N0 và kết quả N2a, N2b, N3, N4 để hình thành lập luận có điều kiện về việc thử nghiệm hướng tiếp cận trên PHP/Web. Các bước triển khai kỹ thuật, gán nhãn và huấn luyện thuộc nhánh riêng, không phải đầu việc tháng 11.
- **Đối chiếu với bảng nhiệm vụ:** N2a, N2b, N3a–N3d và N4 là các nội dung nghiên cứu theo yêu cầu của thầy. N0 là nghiên cứu bổ sung của nhóm về cơ sở lựa chọn VulDeePecker trong bài toán C; N1 là sản phẩm tổng hợp lập luận cho PHP/Web, không phải một khảo sát lặp lại. Không đưa các bước triển khai VulDeePecker trên C, gán nhãn Code Gadget, ký hiệu hóa, vector hóa, huấn luyện/đánh giá hoặc Control Dependency vào bảng công việc và sản phẩm tháng 11.
- **Tải mỗi người:** A chủ trì N0, N3a và N2b phần XSS/HTML; B chủ trì N2a, N2b phần SQLi và tổng hợp N1; C chủ trì N3b–N3d và N4 (kiểm tra SARD PHP #103). B rà soát kỹ thuật N0; A cung cấp đầu vào N0, ví dụ XSS/Sanitizer và rà soát N2a/N2b-SQLi; C cung cấp kết quả khảo sát công cụ/nghiên cứu và dữ liệu cho N1; B tổng hợp các đầu vào để hoàn thiện lập luận lựa chọn hướng nghiên cứu cho PHP/Web. (Lưu ý: Tháng 11 ưu tiên duyệt chéo theo chuyên môn nội dung; từ tháng 12 áp dụng chặt vòng `A → C → B → A` (B duyệt A, C duyệt B, A duyệt C).) Nhánh gán nhãn và phát triển pipeline của nhóm được quản lý riêng, không tính vào tải tháng 11.

### 4.2. Đối chiếu yêu cầu của thầy với việc cần làm

| # | Nội dung thầy yêu cầu | Việc cụ thể | Chủ trì | Người duyệt | Sản phẩm |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Hạn chế của SAST theo quy tắc trên Web | A khảo sát các hạn chế về rule/pattern, Source/Sink, Sanitizer theo ngữ cảnh, luồng dữ liệu và cảnh báo sai; có nguồn và ví dụ PHP. B cung cấp ví dụ SQLi để đối chiếu. | A | C | Bảng N3a về hạn chế SAST theo quy tắc |
| 2 | Công cụ SAST và nghiên cứu ML/DL hiện có trên Web | C khảo sát công cụ và nghiên cứu Web/PHP; ghi rõ phạm vi, cách tiếp cận, dữ liệu, điểm mạnh và giới hạn. Không cài đặt hàng loạt, benchmark hoặc triển khai DAST. | C | A/B | Bảng N3b–N3d tổng hợp công cụ/nghiên cứu và khoảng trống |
| 3 | Khả năng kế thừa phương pháp từ C/C++ sang PHP/Web | B đối chiếu điểm tương đồng/khác biệt; phân tích phần có thể kế thừa và phần cần điều chỉnh. A/C cung cấp ví dụ và rà soát đặc trưng PHP. | B | A/C (A duyệt kỹ thuật, C rà soát PHP) | Bảng N2a đối chiếu C/C++–PHP |
| 4 | Key Point và đặc trưng XSS/SQLi trong PHP | A chủ trì XSS/HTML; B chủ trì SQLi. Làm rõ Key Point, Source, Sink, Sanitizer và ví dụ an toàn/không an toàn. | A (XSS); B (SQLi) | B (XSS); A (SQLi) | Hai bảng N2b-XSS và N2b-SQLi |
| 5 | Kiểm tra bộ dữ liệu chuẩn | C kiểm tra duy nhất SARD PHP #103: cấu trúc, giấy phép, metadata và độ phủ thực tế ba CWE; B rà soát SQLi, A rà soát XSS. | C | A/B | Báo cáo N4 về SARD PHP #103 |

### 4.3. Lịch theo đoạn, 14/11 đến 30/11

| Đoạn | Hoạt động chung | A – Q.Minh | B – Ngọc | C – Thế Tài |
| :--- | :--- | :--- | :--- | :--- |
| **Tuần 1 (14/11 – 20/11)** | Họp khởi động 45 phút ngày 14/11: thống nhất phạm vi câu hỏi nghiên cứu, đầu ra, cách lưu tài liệu và cách phân biệt nhiệm vụ nghiên cứu với nhánh phát triển bài báo riêng. | N0: đọc bài VulDeePecker gốc, xác định bài toán C, các hướng được bài báo đề cập/đối chiếu, lý do lựa chọn Code Gadget và BLSTM, bằng chứng thực nghiệm và giới hạn; N3a: tìm tài liệu về hạn chế SAST theo quy tắc; N2b-XSS: lập danh sách Key Point, Source, Sink, Sanitizer và ngữ cảnh HTML; chuẩn bị ví dụ PHP. | N2a: lập khung đối chiếu C/C++–PHP; N2b-SQLi: xác định Source, Sink, Sanitizer và ví dụ PHP; rà soát kỹ thuật N0; chuẩn bị khung tổng hợp N1 từ các đầu vào của A và C. | N3b–N3d: lập danh sách công cụ SAST và nghiên cứu ML/DL Web/PHP; N4: kiểm tra cấu trúc, metadata, giấy phép và độ phủ sơ bộ của SARD PHP #103. |
| **Tuần 2 (21/11 – 27/11)** | 21/11 rà soát nháp; 24/11 trao đổi phạm vi và phản biện chéo; 27/11 nộp bản nháp các nhiệm vụ nghiên cứu. Không tổ chức gán nhãn Code Gadget trong lịch nghiên cứu tháng 11. | Hoàn thiện N0, N3a và N2b-XSS/HTML với ví dụ an toàn, không an toàn và trường hợp cần kiểm tra thêm; cung cấp đầu vào cho N1; rà soát N2a/N2b-SQLi. | Hoàn thiện N2a và N2b-SQLi; tiếp nhận kết quả N0, N3a, N3b–N3d và N4; bắt đầu tổng hợp N1, ghi rõ luận điểm nào dựa trên bài báo/tài liệu và luận điểm nào là suy luận của nhóm. | Hoàn thiện N3b–N3d; hoàn thiện N4 và bảng độ phủ/metadata SARD PHP #103; cung cấp kết quả khảo sát công cụ/nghiên cứu cho N1. |
| **Tuần 3 (28/11 – 30/11)** | 28/11 duyệt chéo và teach-back; 29/11 chốt báo cáo nghiên cứu và gói quyết định; 30/11 họp đánh giá G1. | Chốt N0, N3a và N2b-XSS; rà soát N1, N2a và N2b-SQLi theo góc nhìn kỹ thuật; nêu điểm còn thiếu nguồn hoặc ví dụ. | Hoàn thiện N1, N2a và N2b-SQLi; tổng hợp gói quyết định; trình bày rõ cơ sở và giới hạn khi cân nhắc chuyển phương pháp sang PHP/Web. | Chốt N3b–N3d và N4; kiểm tra chéo nguồn, metadata và số liệu dataset; rà soát N1, N2a (đặc trưng PHP) và biên bản/kho tài liệu. |

### 4.4. Gói quyết định cho cuộc họp G1 (30/11)

| # | Quyết định | Đề xuất | Căn cứ | Phương án dự phòng |
| :--- | :--- | :--- | :--- | :--- |
| **D1** | Ngôn ngữ mục tiêu | PHP | PHP là ngôn ngữ mục tiêu đã chọn cho đề tài. SARD PHP Test Suite #103 được đề xuất làm bộ dữ liệu duy nhất; nhóm phải kiểm tra trực tiếp số ca, metadata và phân bố nhãn của cả ba CWE trước khi xác nhận mức độ bao phủ. Không ghi số lượng theo CWE khi chưa thống kê từ dữ liệu tải về. Đặc điểm PHP trộn HTML và sử dụng superglobal phù hợp với việc nghiên cứu Key Point, Source và Sink trong ứng dụng web. | Chỉ xem xét đổi ngôn ngữ nếu thầy yêu cầu hoặc dữ liệu/parser PHP không đáp ứng yêu cầu tối thiểu; khi đó phải xin ý kiến thầy và lập lại phương án dữ liệu `[CẦN XÁC NHẬN]`. |
| **D2** | Phạm vi lỗ hổng | Khóa CWE-89, CWE-79, CWE-78; bỏ Path Traversal; thứ tự làm SQLi, XSS, CmdI | Yêu cầu của thầy; SQLi và XSS có Source và Sink rõ nhất để kiểm tra pipeline. | Mở rộng CWE khác chỉ sau G5. |
| **D3** | Phương pháp | Thầy đã xác nhận hướng kết hợp phân tích tĩnh (Key Point, slicing, Code Gadget) với mô hình học sâu kiểu VulDeePecker (gán nhãn, ký hiệu hóa, vector hóa, BLSTM), huấn luyện và đánh giá trên bộ dữ liệu nhóm lựa chọn. DAST không nằm trong phạm vi thực hiện do nhóm thiếu tài nguyên. | Yêu cầu của thầy. Rủi ro lớn nhất là độ phủ, chất lượng nhãn và rò rỉ nhãn của một bộ dữ liệu duy nhất; nhóm kiểm tra sớm bằng thống kê dữ liệu, kiểm tra mẫu và ba thí nghiệm khả thi đầu tháng 12. | Nếu một CWE thiếu dữ liệu, không tự ý bổ sung nguồn thứ hai hoặc sinh dữ liệu để trộn vào dataset; báo cáo độ phủ thực tế và xin ý kiến thầy về điều chỉnh phạm vi. Nếu mô hình chưa vượt đường cơ sở, kiểm tra nhãn và biểu diễn trước, rồi báo cáo trung thực kèm phân tích. |
| **D4** | Dữ liệu chuẩn | Chỉ sử dụng SARD PHP Test Suite #103. Từ bộ dữ liệu này, nhóm tạo các phân vùng huấn luyện, phát triển/validation và kiểm tra/test; không bổ sung CVEfixes, các ứng dụng ngoài phạm vi dataset, dữ liệu GitHub/Kaggle hoặc mẫu tự sinh vào tập thực nghiệm. Cần kiểm tra giấy phép, metadata, số lượng và độ phủ từng CWE trước khi khóa dữ liệu. | Một nguồn dữ liệu duy nhất giúp kiểm soát quy trình và tránh trộn nhãn không đồng nhất; giới hạn là kết quả chỉ phản ánh phạm vi và đặc điểm của SARD PHP #103, không đại diện đầy đủ cho mã PHP thực tế. | Nếu thiếu ca CWE-78, báo cáo độ phủ và xin ý kiến thầy về điều chỉnh phạm vi; không tự bổ sung nguồn dữ liệu khác. |
| **D5** | Đường cơ sở và cấu hình đánh giá | TF-IDF và BLSTM được huấn luyện/đánh giá trên cùng cách chia SARD; thực hiện ablation các thành phần khi khả thi. | Không yêu cầu công cụ ngoài làm đối chứng bắt buộc. | Nếu còn thời gian, chỉ khảo sát tài liệu công cụ tĩnh để đặt kết quả vào bối cảnh, không mở rộng thành hạng mục thực nghiệm. |
| **D6** | Đầu ra | CLI với báo cáo JSON và HTML; xem xét SARIF; giao diện web là mở rộng. | Rẻ hơn giao diện web, không ăn thời gian của lõi phân tích. | Giao diện web nếu đạt G5 sớm. |

### 4.5. Sản phẩm bàn giao tháng 11 và tiêu chí hoàn thành

| Bậc | Sản phẩm | Chủ trì | Hạn |
| :--- | :--- | :--- | :--- |
| 1 – Nghiên cứu | N0: phân tích vì sao VulDeePecker được lựa chọn cho bài toán mã nguồn C; nêu phương pháp được bài báo đề cập/đối chiếu, căn cứ, bằng chứng thực nghiệm và giới hạn. | A – Q.Minh | 27/11; duyệt 28/11 |
| 1 – Yêu cầu thầy | N2a: bảng đối chiếu C/C++–PHP, phần có thể kế thừa và phần cần điều chỉnh. | B – Ngọc | 27/11; duyệt 28/11 |
| 1 – Yêu cầu thầy | N2b-XSS: bảng Key Point, Source, Sink, Sanitizer và ngữ cảnh HTML, kèm ví dụ PHP. | A – Q.Minh | 27/11; duyệt 28/11 |
| 1 – Yêu cầu thầy | N2b-SQLi: bảng Key Point, Source, Sink, Sanitizer, kèm ví dụ PHP an toàn/không an toàn. | B – Ngọc | 27/11; duyệt 28/11 |
| 1 – Yêu cầu thầy | N3a: bảng hạn chế của SAST theo quy tắc trên Web, có nguồn và ví dụ PHP. | A – Q.Minh | 27/11; duyệt 28/11 |
| 1 – Yêu cầu thầy | N3b–N3d: bảng khảo sát công cụ SAST và nghiên cứu ML/DL trên Web/PHP, phạm vi, cách tiếp cận và giới hạn có dẫn chứng. | C – Thế Tài | 27/11; duyệt 28/11 |
| 1 – Yêu cầu thầy | N4: báo cáo SARD PHP #103 về cấu trúc, giấy phép, metadata và độ phủ thực tế ba CWE; có rà soát chéo XSS/SQLi. | C – Thế Tài | 27/11; chốt 29/11 |
| 1 – Tổng hợp | N1: luận chứng có điều kiện về cơ sở lựa chọn hướng nghiên cứu cho PHP/Web, tổng hợp N0, N2a, N2b, N3, N4; nêu giả thuyết, giới hạn và cách kiểm chứng. | B – Ngọc; A/C cung cấp đầu vào | 29/11 |
| 1 | Gói quyết định và danh sách câu hỏi cần thầy xác nhận; phân biệt yêu cầu thầy giao với nghiên cứu bổ sung của nhóm. | B tổng hợp; cả nhóm xác nhận | 30/11 |
| 2 | Báo cáo Bậc 2: tổng quan lỗ hổng, VulDeePecker, chuyển C/C++ sang PHP, phương pháp Web hiện có và dataset. Nhánh phát triển bài báo/pipeline được trình bày riêng nếu cần, không gộp vào sản phẩm nghiên cứu tháng 11. | Mỗi người viết phần chủ trì; B ráp bản | 06/12 |

Tiêu chí "hoàn thành" cho mọi sản phẩm nghiên cứu tháng 11: có người chủ trì và người duyệt; có bản tóm tắt, ví dụ mã cụ thể khi phù hợp và nguồn tham khảo; người duyệt giải thích lại được bằng lời của mình. Tài liệu phải nêu kết quả tìm hiểu, phạm vi bằng chứng và vấn đề còn tồn tại. Không tính sản phẩm gán nhãn Code Gadget, triển khai trên C, ký hiệu hóa, vector hóa hoặc huấn luyện mô hình vào gói bàn giao tháng 11.

### 4.6. Nhánh kỹ thuật riêng: quy trình gán nhãn Code Gadget để hoàn thiện bài báo VulDeePecker (không thuộc kế hoạch nghiên cứu tháng 11)

Gán nhãn Code Gadget không phải một trong các câu hỏi thầy giao và không thuộc lịch công việc, khối lượng hay sản phẩm nghiên cứu tháng 11. Đây là nhánh nhóm chủ động thực hiện riêng để hoàn thiện pipeline/bài báo theo hướng VulDeePecker. Các nội dung dưới đây được giữ lại như ghi chú kỹ thuật cho nhánh riêng và chỉ triển khai theo kế hoạch nội bộ ở giai đoạn phù hợp; không dùng để đánh giá mức hoàn thành tháng 11. Nhãn dự kiến lấy từ metadata và nhãn ca kiểm thử SARD PHP #103; cần kiểm tra ánh xạ ở cấp test case sang gadget quanh Sink trước khi dùng cho huấn luyện.

- **Đơn vị gán nhãn:** Một gadget là một đường đi dữ liệu từ Source đến Sink, đã cắt lát ngược quanh một Key Point, gồm các dòng mã theo thứ tự thực thi.
- **Ba giá trị nhãn:** `1` (`vulnerable`): có lỗ hổng, tức dữ liệu từ Source đến Sink mà không có Sanitizer phù hợp với ngữ cảnh của Sink. `0` (`sanitized`): an toàn, tức có Sanitizer phù hợp hoặc giá trị không đến từ người dùng. `unknown`: không truy vết hết được (include động, hàm chưa định nghĩa); được lọc ra ngay ở tầng phân tích tĩnh (`K + S`), loại khỏi huấn luyện mô hình nhị phân nhưng giữ lại để đo độ phủ.
- **SARD PHP #103:** Mỗi test case được đọc theo metadata và nhãn gốc; chỉ gán nhãn cho gadget khi xác định được quan hệ giữa nhãn test case và Sink tương ứng. Kiểm tra thủ công mẫu đại diện của cả ba CWE; nếu không đủ căn cứ ánh xạ thì gán `unknown`, không suy diễn nhãn.
- Không sử dụng bản vá CVE, CVEfixes hoặc ứng dụng cố ý có lỗi làm nguồn gán nhãn bổ sung trong phiên bản kế hoạch này.
- **Làm sạch & chống rò rỉ nhãn:** Bắt buộc xóa toàn bộ comment (thường chứa mô tả lỗi trong SARD) và ký hiệu hóa tên biến/hàm người dùng (ví dụ: `$tainted` → `VAR1`, `$sanitized` → `VAR2`) cho cả đường cơ sở TF-IDF lẫn BLSTM để triệt tiêu rò rỉ nhãn. Sau ký hiệu hóa, gộp các gadget giống hệt; nếu cùng nội dung nhưng khác nhãn thì loại và ghi vào danh sách xung đột để xem tay.
- **Quy tắc riêng từng CWE:** SQLi: Sanitizer phù hợp gồm truy vấn tham số hóa, ép kiểu số, danh sách cho phép; escape chuỗi chỉ phù hợp khi giá trị nằm trong dấu nháy. XSS: Sanitizer phải khớp ngữ cảnh HTML (`htmlspecialchars` đủ cho nội dung thẻ và thuộc tính có nháy, không đủ cho `script` hay `URL`). CmdI: `escapeshellarg` cho tham số, danh sách cho phép cho lệnh.
- **Kiểm soát chất lượng & vai trò tập vàng:** Khi nhóm thống nhất bắt đầu gán nhãn, mỗi gadget được hai người gán độc lập, người thứ ba phân xử; đo tỉ lệ đồng ý và Cohen’s kappa khi số lượng mẫu đủ. Tập vàng 100 gadget đóng vai trò kiểm định chất lượng quy trình ánh xạ nhãn tự động từ metadata SARD sang Code Gadget, không dùng 100 mẫu này để huấn luyện trực tiếp BLSTM (BLSTM huấn luyện trên T1 đã ánh xạ tự động sau khi kiểm chứng). Mốc số lượng và thời gian gán nhãn do kế hoạch kỹ thuật riêng quyết định, không đặt mốc 45 gadget trong tháng 11. Nếu độ đồng thuận thấp, sửa quy tắc và ghi nhật ký thay đổi.
- **Định dạng dữ liệu (JSONL):** Mỗi dòng gồm: mã mẫu, CWE, nguồn, tệp, dòng của Sink, danh sách dòng của gadget, token sau ký hiệu hóa, nhãn, kiểu nhãn (tự động hay tập vàng), họ ca.
- **Nhật ký:** Mọi thay đổi quy tắc gán nhãn ghi kèm lý do và ngày, để báo cáo chứng minh nhãn không bị chỉnh theo kết quả.
- **Phân công và mốc của nhánh riêng:** A phụ trách XSS, B phụ trách SQLi và các mẫu SQLi bất thường, C phụ trách CmdI và điều phối metadata theo kế hoạch phát triển bài báo riêng. Các bước gán nhãn, symbolization, vectorization, huấn luyện/đánh giá và kiểm chứng Data/Control Dependency không nằm trong lịch nghiên cứu tháng 11; không đưa vào gói sản phẩm hoặc khối lượng tháng 11. Việc nhóm tự nghiên cứu lý do VulDeePecker được chọn cho mã nguồn C (N0) là một nội dung nghiên cứu bổ sung riêng biệt, nhưng vẫn có sản phẩm phân tích trong tháng 11 như đã nêu ở mục 4.2–4.5.

---

## 5. Thiết kế đánh giá thực nghiệm (chốt từ tháng 12)

- **Phân vùng dữ liệu từ một nguồn:** T1: tập huấn luyện từ SARD PHP #103, dùng để huấn luyện mô hình (đã ánh xạ nhãn tự động sau khi kiểm chứng bằng tập vàng). T2: tập validation/phát triển, dùng để chọn siêu tham số và hoàn thiện quy tắc. T3: tập kiểm tra giữ kín đến tháng 03. Do SARD PHP #103 được sinh tổ hợp theo mẫu (`Source × Sanitizer × Sink`), ba phân vùng phải tách theo họ ca hoặc trục sinh tổ hợp gốc sau khi đã xóa comment, ký hiệu hóa và khử trùng lặp, đảm bảo không có hai mẫu gần giống hệt nhau nằm ở cả tập huấn luyện và tập kiểm tra. Báo cáo rõ số lượng unique gadget còn lại sau khử trùng lặp. T1, T2 và T3 đều thuộc cùng SARD PHP #103; không có tập mã nguồn PHP ngoài bộ dữ liệu hoặc nguồn dữ liệu thứ hai.
- **Chỉ số:** True Positive, False Positive, False Negative, Precision, Recall, F1 và confusion matrix, tính riêng cho từng CWE và tổng thể; ghi thêm thời gian chạy.
- **Quy ước khớp:** Một cảnh báo đúng khi trùng tệp, dòng của Sink và nhóm lỗ hổng với đáp án. Chốt có dùng dung sai số dòng hay không và ghi vào báo cáo.
- **Cấu hình đánh giá:** Đường cơ sở TF-IDF (1–2 n-gram + Logistic Regression/SVM); mô hình học sâu BLSTM; cấu hình kết hợp nếu hoàn thiện. Thực hiện ablation để đo đóng góp của các thành phần phân tích và biểu diễn (bỏ Sanitizer, bỏ nhận diện ngữ cảnh HTML, bỏ bước slicing so với cả hàm, hoặc so sánh mức ký hiệu hóa sau khi đã ẩn danh biến lộ nhãn). Bổ sung phân tích lỗi chuyên sâu trên các ca nhạy cảm với trật tự/ngữ cảnh token (Sanitizer đặt sai ngữ cảnh HTML, hoặc Sanitizer áp dụng lên biến khác trước khi nối vào Sink). Không bắt buộc so sánh với Semgrep hoặc công cụ bên ngoài.
- **Không đặt ngưỡng đạt trước:** Ngưỡng đặt sau khi có số liệu sơ bộ ở G3, để mục tiêu có căn cứ.
- **Mối đe dọa đến tính hợp lệ cần nêu trong báo cáo:** SARD là bộ dữ liệu kiểm thử sinh tổ hợp có cấu trúc nên có thể không đại diện đầy đủ cho mã PHP thực tế; số liệu chỉ phản ánh phạm vi PHP và ba CWE có mặt trong bộ dữ liệu; nếu không xóa comment và ký hiệu hóa triệt để tên biến lộ nhãn (`$tainted`, `$sanitized`) thì cả TF-IDF và BLSTM đều có nguy cơ đạt F1 ≈ 1.0 giả tạo; nhãn ở cấp test case có thể không ánh xạ hoàn toàn sang từng gadget; nhóm không được chỉnh quy tắc hoặc mô hình dựa trên T3.

### 5.1. Dữ liệu huấn luyện, mẫu thử và quy trình huấn luyện

Theo hướng thầy xác nhận, nhóm lựa chọn và chuẩn hóa dữ liệu để huấn luyện hệ thống và lấy kết quả cho báo cáo. Do tháng 12 có thi KTHP, quy trình được chia thành phần kiểm tra khả thi nhỏ trong tháng 12 và phần triển khai đầy đủ trong tháng 01. Nguồn dữ liệu duy nhất là SARD PHP #103; thí nghiệm S1 đến S3 tập trung vào độ phủ, chất lượng nhãn, khả năng đọc PHP và sinh Code Gadget.

| Bước | Việc | Chủ trì | Thời điểm |
| :--- | :--- | :--- | :--- |
| 1 | Kiểm tra SARD PHP #103: số lượng/nhãn từng CWE, metadata, giấy phép và các trục sinh tổ hợp (`Source × Sanitizer × Sink`); C chủ trì, B rà SQLi, A rà XSS. Đây là yêu cầu tìm hiểu dataset của thầy; chưa phải hoạt động gán nhãn mở rộng. | C | Tháng 11; rà soát mẫu nhỏ tháng 12 |
| 2 | Đối chiếu prototype C/C++ và kiểm tra parser PHP (`tree-sitter-php` grammar `php`)/sinh Code Gadget trên tập mẫu nhỏ; ưu tiên SQLi. B ghi phần tái sử dụng/viết lại; A/C cung cấp ca chuẩn và chốt giao diện vùng HTML `text`. | B | Tháng 12 thử nhỏ; tháng 01 mở rộng |
| 3 – Nhóm bổ sung | Gán nhãn thí điểm 30 gadget tháng 12; hoàn thiện tập vàng 100 gadget tháng 01 (hai người gán độc lập, người thứ ba phân xử, đo Cohen's kappa) để kiểm định chất lượng quy trình ánh xạ nhãn tự động từ metadata SARD sang Code Gadget. Sau khi kiểm chứng đạt chuẩn, áp dụng ánh xạ tự động cho T1/T2/T3. | C điều phối; A/B/C theo CWE | Tháng 12 (30); tháng 01 (100) |
| 4 – Nhóm bổ sung | Chuẩn hóa/ký hiệu hóa (bắt buộc cho cả TF-IDF và BLSTM): xóa toàn bộ comment, đổi tên biến/hàm người dùng (`VAR1`, `FUN1`,...), giữ nguyên Source, Sink, Sanitizer và chuỗi SQL/HTML. | A | Tháng 01 |
| 5 – Nhóm bổ sung | Vector hóa: TF-IDF baseline (1–2 n-gram) và Word2Vec/token embedding; bộ từ điển TF-IDF và Word2Vec chỉ được fit trên T1 rồi áp dụng lên T2/T3 để chống rò rỉ dữ liệu. | B chủ trì đặc tả; C hỗ trợ triển khai/đo tài nguyên | Tháng 01 |
| 6 – Nhóm bổ sung | Huấn luyện TF-IDF (Logistic Regression/SVM) và BLSTM trên T1 (đã lọc `unknown` ở tầng tĩnh); chọn siêu tham số trên T2, ghi cấu hình/tài nguyên. | C | Tháng 01–02 |
| 7 – Nhóm bổ sung | Đánh giá duy nhất một lần trên T3; so sánh TF-IDF/BLSTM và ablation; phân tích lỗi theo CWE, gồm nhóm ca nhạy cảm trật tự/ngữ cảnh token (Sanitizer sai ngữ cảnh HTML, Sanitizer trên biến khác) và nhánh điều kiện. | C chạy; A phân tích XSS/Sanitizer; B phân tích SQLi/đường dữ liệu | Tháng 03 |
| 8 – Nhóm bổ sung | Tổng hợp bảng số liệu, confusion matrix, phân tích lỗi, giới hạn và khả năng tái lập. | C điều phối; cả nhóm viết phần chuyên đề | Tháng 03–04 |

**Quy tắc huấn luyện chống rò rỉ dữ liệu (bắt buộc):** Trích xuất gadget → Lọc ca `unknown` ở tầng phân tích tĩnh (`K + S`) → Xóa toàn bộ comment & Ký hiệu hóa biến/hàm (áp dụng cho cả TF-IDF và BLSTM) → Khử trùng lặp & loại mẫu xung đột nhãn → Chia T1/T2/T3 theo trục sinh tổ hợp/họ ca → Fit bộ vector hóa (TF-IDF/Word2Vec) chỉ trên T1 → Chọn siêu tham số trên T2 → Đóng băng quy tắc/mô hình và chạy duy nhất một lần trên T3 (tháng 03). Cố định hạt giống ngẫu nhiên, chốt Python 3.11/3.12 và phiên bản thư viện trong `pyproject.toml`; ghi nhật ký mọi thí nghiệm.
