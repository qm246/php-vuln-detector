# N2a. Khả năng kế thừa phương pháp từ C/C++ sang PHP/Web

**Phụ trách:** B -- Ngô Ngọc\
**Rà soát:** A (kỹ thuật), C (đặc trưng PHP)\
**Giai đoạn:** Nghiên cứu lý thuyết tháng 11/2026.

## 1. Mục tiêu và phạm vi

Đối chiếu phương pháp phân tích mã C/C++ với PHP để xác định phần có thể
kế thừa, phần phải điều chỉnh và phần chưa nên cam kết trong MVP. Đây là
nhiệm vụ nghiên cứu; tháng 11 không triển khai parser PHP, PHP slicing
hay trích xuất PHP Code Gadget.

## 2. Cơ sở phương pháp

VulDeePecker sử dụng ba bước chính:

1.  **Key Point:** vị trí mã trọng tâm, thường là lời gọi hàm/API liên
    quan nguy cơ.
2.  **Program Slicing:** trích xuất câu lệnh có quan hệ phụ thuộc dữ
    liệu với Key Point.
3.  **Code Gadget:** gom câu lệnh liên quan thành đoạn mã đầu vào cho
    bước tiếp theo.

Prototype C/C++ của nhóm tham khảo ba bước này. Prototype dùng
Tree-sitter, danh sách 13 API, slicing theo biến/tham số và phạm vi cùng
tệp; chưa xử lý pointer alias, phân tích liên tệp hoặc đầy đủ control
dependency. Đây không phải pipeline PHP.

## 3. Bảng đối chiếu C/C++ và PHP

  ---------------------------------------------------------------------------
  Thành phần        C/C++             PHP/Web               Đánh giá
  ----------------- ----------------- --------------------- -----------------
  Parser            C/C++ grammar     Cần PHP grammar; PHP  Phải thay
                                      có thể xen kẽ HTML    parser/grammar

  Key Point         Lời gọi API nhạy  Sink theo CWE như     Kế thừa ý tưởng,
                    cảm như `strcpy`, `mysqli_query`,       thay danh
                    `memcpy`          `echo`, `exec`        sách/quy tắc

  Source            `argv`, `recv`,   `$_GET`, `$_POST`,    Bổ sung mô hình
                    file, socket      `$_COOKIE`,           Source PHP
                                      `$_REQUEST`,          
                                      `$_FILES`             

  Sink              API thao tác bộ   API truy vấn SQL,     Xây dựng Sink
                    nhớ/tài nguyên    xuất HTML, thực thi   theo CWE
                                      lệnh                  

  Data dependency   Gán, truyền tham  Thêm superglobal,     Kế thừa nguyên
                    số, sử dụng biến  mảng, nối chuỗi, ép   lý, mở rộng quy
                                      kiểu, đối tượng       tắc

  Backward slicing  Truy ngược từ Key Truy ngược từ Sink    Kế thừa nguyên
                    Point về khai     qua biến, mảng, nối   lý, tăng độ phức
                    báo/gán/lời gọi   chuỗi, tham số về     tạp
                                      Source                

  Forward slicing   Theo dõi dữ liệu  Theo dõi dữ liệu từ   Có thể kế thừa,
                    từ nguồn đến nơi  superglobal đến Sink  cần kiểm chứng
                    sử dụng                                 

  Liên hàm          Prototype chỉ hỗ  Có hàm người dùng,    Mở rộng có kiểm
                    trợ trường hợp    include/require và    soát
                    đơn giản cùng tệp lời gọi động          

  Liên tệp          Prototype hiện    `include`/`require`   Chưa áp dụng
                    chưa hỗ trợ đầy   phổ biến              nguyên trạng
                    đủ                                      

  Kiểu dữ liệu      Kiểu tĩnh trong   Kiểu động, ép kiểu và Điều chỉnh phân
                    nhiều trường hợp  chuyển đổi ngầm       tích giá trị

  Mảng              Mảng/con trỏ,     Mảng nhiều cấp, khóa  Mô hình hóa truy
                    alias phức tạp    động                  cập phần tử

  Lời gọi động      Function          Callable, biến hàm,   Có thể mất đích
                    pointer/cơ chế    phương thức động,     gọi; ghi
                    gián tiếp         biến biến             `unknown`

  HTML context      Không phải đặc    PHP thường sinh HTML  Cần tầng phân
                    trưng chung của   và trộn PHP/HTML      tích ngữ cảnh cho
                    C/C++                                   XSS

  Sanitizer         Không có bộ       Phụ thuộc CWE/ngữ     Xây dựng quy tắc
                    Sanitizer chung   cảnh                  riêng

  Code Gadget       Gom câu lệnh liên Gom đường đi          Kế thừa ý tưởng,
                    quan Key Point    Source--Sink và       đổi hợp đồng dữ
                                      Sanitizer             liệu
  ---------------------------------------------------------------------------

## 4. Những điểm phải điều chỉnh

### 4.1. Parser và HTML xen kẽ

Parser C/C++ không dùng trực tiếp cho PHP. Kế hoạch kỹ thuật định hướng
dùng grammar `php` của tree-sitter-php vì hỗ trợ PHP xen kẽ HTML;
`php_only` không đáp ứng đầy đủ trường hợp này. Tuy nhiên, vùng HTML thô
không tự động trở thành cây DOM HTML hoàn chỉnh, nên cần phối hợp bộ
phân tích ngữ cảnh HTML nhẹ do nhánh A phụ trách.

### 4.2. Source và Sink

Key Point có thể ánh xạ sang Sink theo từng CWE:

-   SQLi: `mysqli_query()`, `PDO::query()`, `PDO::exec()` và API thực
    thi truy vấn tương ứng.
-   XSS: `echo`, `print`, `printf` và vị trí render HTML.
-   Command Injection: `system()`, `exec()`, `shell_exec()`,
    `passthru()`, `popen()`, `proc_open()`.

Source cần nhận diện dữ liệu không tin cậy từ superglobal và các nguồn
đầu vào khác. Không phải mọi biến superglobal đều tự động tạo lỗ hổng;
phải chứng minh đường dữ liệu tới Sink.

### 4.3. Slicing trong PHP

Nguyên lý slicing vẫn dùng được: bắt đầu từ giá trị tại Sink, truy vết
phép gán, nối chuỗi, truyền tham số và thao tác ảnh hưởng giá trị. Độ
khó tăng do mảng nhiều cấp, kiểu động, hàm/callable động,
include/require và luồng liên tệp.

MVP nên ưu tiên trường hợp truy vết chắc chắn. Trường hợp không xác định
được đích gọi hoặc không phân tích được include nên ghi `unknown`, không
kết luận an toàn.

### 4.4. Sanitizer

Sanitizer phải khớp Sink:

-   SQLi: ưu tiên prepared statement/parameter binding.
-   XSS: mã hóa đầu ra đúng ngữ cảnh HTML/attribute/script/URL.
-   Command Injection: ưu tiên tránh shell; nếu bắt buộc, kiểm soát lệnh
    và tham số bằng allowlist, escaping đúng vị trí.

## 5. Phân loại khả năng kế thừa

  -----------------------------------------------------------------------
  Nhóm                                Nội dung
  ----------------------------------- -----------------------------------
  Có thể kế thừa                      Ý tưởng Key Point; data dependency;
                                      backward/forward slicing; gom câu
                                      lệnh thành Code Gadget; pipeline
                                      theo mô-đun.

  Phải điều chỉnh                     Parser/grammar; Source/Sink;
                                      superglobal; mảng; nối chuỗi; kiểu
                                      động; hàm/include; Sanitizer theo
                                      CWE; HTML context.

  Chưa cam kết trong MVP              Phân tích đầy đủ lời gọi động,
                                      alias phức tạp, include động, liên
                                      tệp tổng quát và toàn bộ control
                                      dependency.
  -----------------------------------------------------------------------

## 6. Đối chiếu prototype C/C++ hiện có

  -----------------------------------------------------------------------
  Bước                    Prototype C/C++         Hướng điều chỉnh dự
                                                  kiến
  ----------------------- ----------------------- -----------------------
  Key Point               Tree-Sitter C; nhận     Parser PHP; cấu hình
                          diện lời gọi tên định   Sink theo CWE
                          danh trong              
                          `api_list.json`; 13 API 

  Slicing                 Theo biến/tham số;      Theo biến, phần tử
                          backward data           mảng, nối chuỗi, tham
                          dependency; hàm cùng    số; truy vết
                          tệp; không pointer      Source--Sink
                          alias                   

  Code Gadget             Gom câu lệnh theo hàm,  Gom trace PHP theo
                          sắp dòng, bỏ trùng, nối Sink, giữ
                          theo slice              Source/Sanitizer và vị
                                                  trí tệp/dòng

  Trạng thái              Prototype C/C++, dừng ở PHP chưa triển khai
                          Step II.1               trong tháng 11
  -----------------------------------------------------------------------

## 7. Kết luận

Có thể kế thừa nguyên lý Key Point--Slicing--Code Gadget từ C/C++ sang
PHP, nhưng không thể tái sử dụng nguyên trạng parser, danh sách API và
quy tắc truy vết. Cần điều chỉnh lớn ở Source/Sink/Sanitizer của Web,
kiểu động, mảng, include/require, lời gọi động và ngữ cảnh HTML.

Kết luận của N2a: hướng tiếp cận có cơ sở để thử nghiệm trên PHP trong
phạm vi giới hạn; các trường hợp không truy vết đầy đủ phải được ghi
nhận là `unknown`.

## 8. Tài liệu tham khảo

1.  Z. Li et al., "VulDeePecker: A Deep Learning-Based System for
    Vulnerability Detection," NDSS, 2018. DOI:
    https://doi.org/10.14722/ndss.2018.23158.
2.  PHP Manual: https://www.php.net/manual/en/.
3.  Tree-sitter PHP grammar:
    https://github.com/tree-sitter/tree-sitter-php.
4.  MITRE CWE-89, CWE-79, CWE-78: https://cwe.mitre.org/.
5.  Tài liệu prototype nhóm: `Summary_KeyPoint_Slicing_CodeGadget.docx`.
