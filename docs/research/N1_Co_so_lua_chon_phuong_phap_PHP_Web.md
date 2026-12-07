# N1. Cơ sở lựa chọn phương pháp cho bài toán Web/PHP

**Phụ trách:** B -- Ngô Ngọc\
**Phạm vi:** PHP; CWE-89 (SQLi), CWE-79 (XSS), CWE-78 (Command
Injection).

## 1. Mục tiêu

N1 tổng hợp N0, N2a, N2b, N3a--N3d và N4 để trả lời: vì sao nhóm có cơ
sở thử điều chỉnh hướng tiếp cận VulDeePecker sang PHP/Web, và những
điều kiện nào có thể khiến hướng này không hiệu quả?

N1 là luận chứng lựa chọn hướng nghiên cứu, không phải bằng chứng thực
nghiệm cho thấy phương pháp đề xuất tốt hơn SAST hay mô hình khác.

## 2. Cơ sở lựa chọn

### 2.1. Kế thừa có chọn lọc từ VulDeePecker

VulDeePecker biểu diễn mã nguồn thành Code Gadget trước khi đưa vào mô
hình học sâu. Quy trình liên quan gồm:

-   **Key Point:** vị trí mã trọng tâm, trong bài báo chủ yếu là lời gọi
    hàm/API liên quan đến nguy cơ.
-   **Program Slicing:** trích xuất các câu lệnh có quan hệ phụ thuộc dữ
    liệu với Key Point.
-   **Code Gadget:** tổ chức các câu lệnh liên quan thành đoạn mã đầu
    vào cho bước xử lý tiếp theo.

Với PHP/Web, nhóm có thể nghiên cứu việc dùng Sink làm điểm neo, truy
vết ngược về Source và kiểm tra Sanitizer trên đường dữ liệu. Tuy nhiên,
không thể bê nguyên parser, danh sách API hay quy tắc C/C++ sang PHP.

### 2.2. Vì sao cần phân tích luồng dữ liệu

Một hàm truy vấn SQL không tự động đồng nghĩa với SQLi. Rủi ro phụ thuộc
vào việc dữ liệu không tin cậy có ảnh hưởng đến câu SQL hay không và có
được xử lý phù hợp hay không. Vì vậy, chỉ dò tên Sink có thể thiếu ngữ
cảnh; cần truy vết Source--Sink và các phép biến đổi ở giữa.

### 2.3. Vai trò của Sanitizer

Sanitizer phải phù hợp với CWE và ngữ cảnh. Prepared statement là biện
pháp ưu tiên cho SQLi; mã hóa đầu ra phải phù hợp ngữ cảnh đối với XSS;
xử lý tham số/lệnh phải phù hợp với Command Injection. Không nên coi một
hàm xử lý dữ liệu là Sanitizer chung cho mọi loại lỗ hổng.

## 3. Khả năng áp dụng trên PHP/Web

Các đặc trưng cần tính đến:

-   Superglobal: `$_GET`, `$_POST`, `$_COOKIE`, `$_REQUEST`, `$_FILES`,
    `$_SERVER`.
-   Kiểu dữ liệu động, ép kiểu và chuyển đổi ngầm.
-   Mảng nhiều cấp và truy cập phần tử bằng khóa.
-   Nối chuỗi để tạo SQL, HTML hoặc lệnh hệ điều hành.
-   Hàm động, callable, biến biến và phương thức động.
-   PHP trộn HTML; phân tích PHP đơn thuần chưa đủ để hiểu ngữ cảnh XSS.
-   `include`/`require`, có thể làm luồng dữ liệu đi qua nhiều tệp.

Do đó, cần grammar PHP hỗ trợ HTML xen kẽ, quy tắc Source/Sink/Sanitizer
theo CWE và giới hạn rõ phạm vi liên hàm/liên tệp. Trường hợp không phân
tích đầy đủ nên được ghi nhận là `unknown`, không mặc định an toàn.

## 4. Tổng hợp các hướng hiện có

### 4.1. SAST theo quy tắc

SAST theo quy tắc có ưu điểm là dễ giải thích và chỉ ra mẫu nguy hiểm.
Tuy nhiên, độ bao phủ phụ thuộc tập quy tắc, khả năng nhận diện
Source/Sink, truy vết luồng dữ liệu và mô hình hóa Sanitizer/ngữ cảnh.
Quy tắc thiếu bao phủ có thể bỏ sót; quy tắc quá rộng có thể tạo cảnh
báo sai.

Không kết luận mọi công cụ rule-based đều kém. Cần dùng dẫn chứng và ví
dụ cụ thể trong N3a, đồng thời ghi rõ phiên bản/cấu hình công cụ.

### 4.2. Công cụ và nghiên cứu ML/DL

Khi tổng hợp N3b--N3d, đối chiếu các tiêu chí: ngôn ngữ hỗ trợ; loại lỗ
hổng; kỹ thuật phân tích/biểu diễn; dữ liệu và cách gán nhãn; đầu ra;
giới hạn được công bố. Chỉ đưa các công cụ/nghiên cứu đã kiểm tra nguồn.
**Không đưa CodeQL vào bản tổng hợp này.**

## 5. Dữ liệu và khả năng kiểm chứng

Theo kế hoạch v3.4, nguồn dữ liệu duy nhất là SARD -- PHP Test Suite
#103. Trước khi sử dụng cần kiểm tra cấu trúc archive, định danh test
case, metadata, nhãn gốc, quan hệ giữa nhãn test case và Sink/gadget,
mẫu trùng lặp, trường hợp nhiều CWE, giấy phép và điều kiện sử dụng.

Số lượng lọc sơ bộ theo tên CWE trong archive không được coi là số test
case duy nhất hoặc số nhãn hợp lệ khi chưa đối chiếu metadata và mẫu
gốc. N1 chỉ dùng số liệu N4 đã xác minh; nếu chưa xác minh phải ghi rõ
là số liệu sơ bộ.

## 6. Hướng nghiên cứu và giả thuyết

Đề xuất thử nghiệm pipeline gồm: (1) phân tích cú pháp PHP và nhận diện
Sink/Key Point; (2) truy vết ngược về Source; (3) kiểm tra Sanitizer
theo CWE/ngữ cảnh; (4) sinh Code Gadget; (5) chuẩn hóa, biểu diễn và
đánh giá mô hình.

  -----------------------------------------------------------------------
  Câu hỏi                 Giả thuyết cần kiểm     Cách kiểm chứng
                          chứng                   
  ----------------------- ----------------------- -----------------------
  RQ1                     Key                     Đối chiếu C/C++--PHP;
                          Point--Slicing--Code    đo tỷ lệ phân tích đúng
                          Gadget có thể kế thừa   trên ca chuẩn.
                          một phần nhưng phải     
                          điều chỉnh cho          
                          PHP/HTML.               

  RQ2                     Sanitizer và phụ thuộc  Ablation bật/tắt thành
                          điều kiện có thể ảnh    phần; so sánh
                          hưởng kết quả.          Precision, Recall, F1.

  RQ3                     BLSTM có thể học thông  So sánh TF-IDF và BLSTM
                          tin thứ tự/ngữ cảnh,    trên cùng dữ liệu đã
                          nhưng không chắc vượt   làm sạch/ký hiệu hóa.
                          TF-IDF trên gadget PHP  
                          ngắn.                   

  RQ4                     Các thành phần phân     Ablation theo Key
                          tích có mức đóng góp    Point, slicing, Code
                          khác nhau.              Gadget, Sanitizer và mô
                                                  hình.
  -----------------------------------------------------------------------

## 7. Điều kiện có thể khiến hướng tiếp cận không hiệu quả

-   Parser không xử lý đúng cú pháp PHP hoặc HTML xen kẽ.
-   Slicing bỏ sót dữ liệu qua mảng, alias, hàm động, include hoặc nhiều
    tệp.
-   Nhận diện Sanitizer sai ngữ cảnh.
-   Nhãn test case không ánh xạ chính xác sang từng Code Gadget.
-   SARD có cấu trúc sinh tổ hợp, chưa chắc đại diện đầy đủ mã PHP thực
    tế.
-   TF-IDF có thể ngang hoặc tốt hơn BLSTM trên dữ liệu ngắn, giàu từ
    khóa.
-   Comment/tên biến làm lộ nhãn gây kết quả đánh giá cao giả tạo.

## 8. Kết luận

Nhóm có cơ sở để **thử nghiệm có điều kiện** việc kế thừa Key
Point--Slicing--Code Gadget cho PHP, tập trung vào đường đi Source--Sink
và Sanitizer. Chưa có cơ sở kết luận phương pháp tốt hơn SAST hay mô
hình khác. Điều đó chỉ có thể được xác định sau khi hoàn thiện parser,
xác minh nhãn, khử trùng lặp, chia dữ liệu chống rò rỉ và đánh giá bằng
Precision, Recall, F1 cùng phân tích lỗi theo CWE.

## 9. Đầu vào và tài liệu cần gắn

1.  Z. Li et al., "VulDeePecker: A Deep Learning-Based System for
    Vulnerability Detection," NDSS, 2018. DOI:
    https://doi.org/10.14722/ndss.2018.23158.
2.  MITRE CWE-89: https://cwe.mitre.org/data/definitions/89.html.
3.  MITRE CWE-79: https://cwe.mitre.org/data/definitions/79.html.
4.  MITRE CWE-78: https://cwe.mitre.org/data/definitions/78.html.
5.  N0 (A); N2a và N2b-SQLi (B); N2b-XSS/N3a (A); N3b--N3d và N4 (C),
    sau khi rà soát nguồn.
