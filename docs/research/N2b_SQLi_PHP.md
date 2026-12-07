# N2b-SQLi. Key Point, Source, Sink và Sanitizer cho SQL Injection trong PHP

**Phụ trách:** B -- Ngô Ngọc\
**Rà soát:** A\
**Phạm vi:** CWE-89 -- SQL Injection\
**Giai đoạn:** Nghiên cứu lý thuyết tháng 11/2026.

## 1. Mục tiêu

Xác định Key Point, Source, Sink, Sanitizer/biện pháp phòng vệ và ví dụ
PHP an toàn/không an toàn cho SQL Injection. Đây là đặc tả nghiên cứu,
không phải kết quả triển khai bộ phát hiện SQLi hoàn chỉnh.

## 2. Cơ sở nhận diện

SQL Injection xảy ra khi dữ liệu không tin cậy có thể làm thay đổi cấu
trúc hoặc ngữ nghĩa câu SQL được thực thi. Nguy cơ thường xuất hiện khi
chương trình ghép trực tiếp dữ liệu đầu vào vào chuỗi truy vấn.

Không thể kết luận có SQLi chỉ vì chương trình gọi hàm truy vấn. Cần xác
định dữ liệu nào ảnh hưởng câu SQL, nguồn dữ liệu có không tin cậy không
và cơ chế bảo vệ có phù hợp không.

## 3. Source -- Sink -- Sanitizer

### 3.1. Source

  -----------------------------------------------------------------------
  Source                  Ý nghĩa                 Lưu ý
  ----------------------- ----------------------- -----------------------
  `$_GET`                 Tham số URL/query       Client kiểm soát
                          string                  

  `$_POST`                Dữ liệu HTTP POST       Client kiểm soát

  `$_REQUEST`             Tập hợp dữ liệu request Cần xét cấu hình
                          theo cấu hình PHP       

  `$_COOKIE`              Cookie gửi từ client    Không được tin cậy

  `$_FILES`               Metadata/thông tin      Giá trị có thể ảnh
                          upload                  hưởng truy vấn; nội
                                                  dung file xét riêng

  `$_SERVER`              Thông tin               Một số trường chịu ảnh
                          request/server          hưởng request; không
                                                  mặc định mọi phần tử
                                                  đều không tin cậy như
                                                  nhau
  -----------------------------------------------------------------------

Dữ liệu từ API, file hoặc database cũng có thể không đáng tin cậy tùy
nguồn gốc. Phạm vi ban đầu ưu tiên các superglobal phổ biến.

### 3.2. Sink

  -----------------------------------------------------------------------------------
  Sink                                Chức năng               Vai trò
  ----------------------------------- ----------------------- -----------------------
  `mysqli_query($conn, $sql)`         Thực thi truy vấn       Sink nếu `$sql` có dữ
                                      MySQLi                  liệu không tin cậy

  `mysqli_multi_query($conn, $sql)`   Thực thi nhiều câu lệnh Sink cần kiểm tra chặt

  `PDO::query($sql)`                  Thực thi truy vấn PDO   Sink nếu SQL được tạo
                                                              từ dữ liệu không tin
                                                              cậy

  `PDO::exec($sql)`                   Thực thi câu lệnh SQL   Sink nếu câu lệnh ghép
                                                              dữ liệu không tin cậy
  -----------------------------------------------------------------------------------

`PDO::prepare()` tạo prepared statement nhưng không đồng nghĩa truy vấn
đã được thực thi. Cần theo dõi việc bind tham số và gọi `execute()`.

### 3.3. Sanitizer/biện pháp phòng vệ

  -------------------------------------------------------------------------------
  Biện pháp                       Đánh giá                Điều kiện/giới hạn
  ------------------------------- ----------------------- -----------------------
  Prepared statement + parameter  Ưu tiên                 Giá trị được truyền như
  binding                                                 tham số, không ghép vào
                                                          cấu trúc SQL

  Ép kiểu số (`(int)`, `intval`)  Phù hợp với trường cần  Không thay thế
                                  kiểu số                 parameter binding cho
                                                          mọi dữ liệu

  Allowlist                       Phù hợp tên cột, bảng,  Phải ánh xạ từ danh
                                  hướng sắp xếp hoặc lựa  sách cho phép cố định
                                  chọn động               

  `mysqli_real_escape_string()`   Có điều kiện            Đúng kết nối/charset và
                                                          ngữ cảnh chuỗi; không
                                                          thay prepared statement

  `addslashes()`                  Không đủ để coi là bảo  Không thay escaping
                                  vệ SQLi tổng quát       theo driver/charset
                                                          hoặc prepared statement

  `htmlspecialchars()` /          Không phải Sanitizer    Dành cho ngữ cảnh HTML
  `htmlentities()`                SQLi                    
  -------------------------------------------------------------------------------

Không gắn nhãn một hàm là Sanitizer SQLi chỉ dựa vào tên gọi; cần xem dữ
liệu được xử lý, driver và ngữ cảnh.

## 4. Key Point

Key Point có thể đặt tại Sink thực thi truy vấn, ví dụ:

-   `mysqli_query($conn, $sql)`
-   `mysqli_multi_query($conn, $sql)`
-   `$pdo->query($sql)`
-   `$pdo->exec($sql)`

Từ Sink, hệ thống truy vết ngược các biến tạo nên câu SQL để tìm Source
và các thao tác xử lý ở giữa. Sink không tự động đồng nghĩa với lỗ hổng:
câu SQL hằng số hoặc prepared statement đúng cách không nên bị kết luận
SQLi chỉ vì có lời gọi truy vấn.

## 5. Ví dụ PHP

### 5.1. Không an toàn -- nối trực tiếp dữ liệu đầu vào

``` php
<?php
$conn = new mysqli("localhost", "app", "password", "demo");

$id = $_GET['id'];                         // Source
$sql = "SELECT * FROM users WHERE id = " . $id;
$result = mysqli_query($conn, $sql);       // Sink
?>
```

  -----------------------------------------------------------------------------
  Thành phần              Mã                            Nhận xét
  ----------------------- ----------------------------- -----------------------
  Source                  `$_GET['id']`                 Client kiểm soát

  Data flow               Nối `$id` vào `$sql`          Dữ liệu ảnh hưởng trực
                                                        tiếp câu SQL

  Key Point/Sink          `mysqli_query($conn, $sql)`   Thực thi câu truy vấn
                                                        đã ghép

  Sanitizer               Không có                      Không có cơ chế ngăn
                                                        thay đổi cấu trúc SQL
  -----------------------------------------------------------------------------

Đây là mẫu có nguy cơ SQLi vì dữ liệu request được nối trực tiếp vào
truy vấn trước khi thực thi.

### 5.2. An toàn hơn -- prepared statement với PDO

``` php
<?php
$pdo = new PDO(
    "mysql:host=localhost;dbname=demo;charset=utf8mb4",
    "app",
    "password"
);

$id = $_GET['id'];                         // Source

$stmt = $pdo->prepare(
    "SELECT * FROM users WHERE id = :id"
);
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();                          // Thực thi prepared statement
?>
```

  -----------------------------------------------------------------------------------------
  Thành phần              Mã                                        Nhận xét
  ----------------------- ----------------------------------------- -----------------------
  Source                  `$_GET['id']`                             Dữ liệu không tin cậy

  Chuẩn bị                `$pdo->prepare(...)`                      SQL dùng placeholder

  Bind                    `bindValue(':id', $id, PDO::PARAM_INT)`   Giá trị truyền riêng
                                                                    khỏi cấu trúc SQL

  Thực thi                `$stmt->execute()`                        Thực thi prepared
                                                                    statement

  Kết luận                Prepared statement đúng cách              Không kết luận SQLi chỉ
                                                                    vì Source tới
                                                                    `execute()`
  -----------------------------------------------------------------------------------------

### 5.3. Tên cột động -- cần allowlist

``` php
<?php
$allowedSort = ['id', 'name', 'created_at'];
$sort = $_GET['sort'] ?? 'id';

if (!in_array($sort, $allowedSort, true)) {
    $sort = 'id';
}

$sql = "SELECT id, name FROM users ORDER BY " . $sort;
$result = mysqli_query($conn, $sql);
?>
```

Tên cột/từ khóa SQL không thể bind như giá trị thông thường. Cần ánh xạ
đầu vào qua allowlist và chứng minh biến chỉ nhận giá trị được cho phép.
Không đánh dấu an toàn chỉ vì có câu lệnh `if`; phải kiểm tra điều kiện
và luồng gán thực tế.

## 6. Quy trình phân tích đề xuất

1.  Phân tích cú pháp PHP và xác định Sink.
2.  Với mỗi Sink, lấy biến/biểu thức chứa câu SQL làm Key Point.
3.  Truy vết ngược phép gán, nối chuỗi, truyền tham số và truy cập mảng.
4.  Kiểm tra dữ liệu có bắt nguồn từ Source không tin cậy không.
5.  Kiểm tra prepared statement, parameter binding, ép kiểu hoặc
    allowlist trên đúng đường dữ liệu.
6.  Kết luận:
    -   `vulnerable`: có đường Source--Sink và không có biện pháp bảo vệ
        phù hợp.
    -   `sanitized`: có cơ chế phù hợp và đủ căn cứ xác nhận.
    -   `unknown`: không truy vết đầy đủ, gặp hàm/include động hoặc
        không xác định được cách xử lý.

`unknown` không đồng nghĩa an toàn; đây là trạng thái thể hiện giới hạn
phân tích.

## 7. Các trường hợp tránh kết luận sai

-   Có `mysqli_query()` không có nghĩa chắc chắn có SQLi.
-   Có `PDO::prepare()` chưa đủ; cần kiểm tra placeholder, bind và
    execute.
-   `htmlspecialchars()` không phải Sanitizer SQLi.
-   `addslashes()` không được mặc định xem là bảo vệ đầy đủ.
-   Escape chuỗi chỉ có ý nghĩa khi đúng driver, charset và ngữ cảnh.
-   Tên bảng/tên cột cần allowlist, không xử lý như tham số giá trị
    thông thường.
-   Không suy ra an toàn chỉ từ sự tồn tại của nhánh kiểm tra.

## 8. Kết luận

Đối với CWE-89 trong PHP, Sink có thể làm Key Point để bắt đầu phân
tích, sau đó truy vết ngược tới Source như `$_GET`, `$_POST`,
`$_REQUEST`, `$_COOKIE`. Trọng tâm là cách dữ liệu ảnh hưởng câu SQL và
cơ chế bảo vệ có đúng ngữ cảnh hay không.

Prepared statement với parameter binding là biện pháp ưu tiên. Ép kiểu
và allowlist hữu ích trong trường hợp phù hợp; escaping thủ công cần
điều kiện chặt chẽ. Hệ thống cần giữ trạng thái `unknown` khi không đủ
thông tin kết luận.

## 9. Tài liệu tham khảo

1.  MITRE CWE-89: https://cwe.mitre.org/data/definitions/89.html.
2.  PHP Manual -- SQL Injection:
    https://www.php.net/manual/en/security.database.sql-injection.php.
3.  PHP Manual -- PDO::prepare:
    https://www.php.net/manual/en/pdo.prepare.php.
4.  PHP Manual -- PDOStatement::bindValue:
    https://www.php.net/manual/en/pdostatement.bindvalue.php.
5.  PHP Manual -- PDOStatement::execute:
    https://www.php.net/manual/en/pdostatement.execute.php.
6.  PHP Manual -- mysqli::prepare:
    https://www.php.net/manual/en/mysqli.prepare.php.
7.  OWASP SQL Injection Prevention Cheat Sheet:
    https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html.
8.  Z. Li et al., "VulDeePecker: A Deep Learning-Based System for
    Vulnerability Detection," NDSS, 2018. DOI:
    https://doi.org/10.14722/ndss.2018.23158.
