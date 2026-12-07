# N3a — Hạn chế của phân tích tĩnh theo quy tắc (Rule-based SAST) trên Web/PHP

## Thông tin nhiệm vụ & Trạng thái

- **Mã nhiệm vụ:** `N3a` — *Hạn chế của SAST theo quy tắc trên Web (yêu cầu thầy)*
- **Chủ trì:** A – Q.Minh
- **Phối hợp:** B – Ngô Ngọc (góp ý ví dụ SQLi & liên hệ `N1`/`N2a`), C – Thế Tài (rà soát nguồn và phạm vi)
- **Người duyệt (Tháng 11 theo chuyên môn):** C – Thế Tài
- **Trạng thái:** `Hoàn thiện v1.0` — Sẵn sàng bàn giao duyệt chéo `G1`
- **Tài liệu liên kết:** [Kế hoạch NCKH v3.4](../plan/nckh-plan.md) · [Danh mục nghiên cứu tháng 11 (`G1`)](README.md) · [Quy tắc đóng góp](../../CONTRIBUTING.md)

> [!IMPORTANT]
> **Ranh giới phạm vi của `N3a` (theo Mục 1.4, 4.1A và 4.5 của Kế hoạch NCKH v3.4):**
> 1. Phân tích các hạn chế của SAST dựa trên quy tắc (cả *pattern-based* và *rule-based taint*) đối với **CWE-89 (SQLi), CWE-79 (XSS) và CWE-78 (CmdI)** trong mã PHP.
> 2. Mọi luận điểm đều phải dẫn nguồn học thuật/tài liệu chuẩn và kèm ví dụ PHP minh họa; tách bạch rõ bằng chứng tài liệu với nhận định của nhóm.
> 3. **Không** khái quát rằng mọi công cụ SAST theo quy tắc đều kém; giữ đánh giá cân bằng về điểm mạnh lẫn điều kiện mà SAST hiện đại vẫn xử lý tốt.
> 4. **Không** cài đặt benchmark hàng loạt hay đưa DAST vào phạm vi nghiên cứu.

---

## 1. Bản tóm tắt 1 trang (Executive Summary — chuẩn bị duyệt chéo G1)

**Câu hỏi định hướng:** Các phương pháp SAST dựa trên quy tắc có những hạn chế nào liên quan đến phát hiện XSS (CWE-79), SQLi (CWE-89) và Command Injection (CWE-78) trong PHP?

**1. Phân biệt hai tầng của SAST theo quy tắc trên Web/PHP:**
- **Khớp mẫu cú pháp / AST (*Pattern-based*):** Tìm trực tiếp biểu thức nguy hiểm cục bộ (ví dụ `system($_GET['cmd'])` hoặc nối chuỗi trong `mysqli_query`). Rất nhanh nhưng dễ bỏ sót khi dữ liệu đi qua nhiều biến trung gian hoặc hàm bọc (*wrapper*).
- **Truy vết luồng dữ liệu theo quy tắc (*Rule-based Taint Analysis*):** Dựng đồ thị luồng dữ liệu từ danh sách *Source* đến *Sink*, trừ các đường đi qua *Sanitizer* được khai báo sẵn trong bộ luật. Dù chính xác hơn pattern-based, phương pháp này vẫn bị giới hạn bởi chính bộ quy tắc và mô hình hóa ngữ nghĩa PHP.

**2. Tóm lược 6 nhóm hạn chế cốt lõi (`H1`–`H6`) trên PHP:**
- **`H1` Phụ thuộc độ phủ tập quy tắc Source–Sink–Sanitizer:** Dễ bỏ sót (*False Negative — FN*) khi mã dùng wrapper DB/lệnh tự viết hoặc báo sai (*False Positive — FP*) khi không nhận ra sanitizer nội bộ.
- **`H2` Biến thể cú pháp & tính động cao của PHP:** Hơn `1,200` hàm tích hợp cùng cấu trúc động (`$$a`, gọi hàm qua biến `$fn(...)`, backtick `` `...` ``, magic methods) khiến các bộ luật tĩnh khó mô phỏng đầy đủ.
- **`H3` Thiếu nhạy ngữ cảnh đối với Sanitizer:** Quy tắc coi một hàm làm sạch là an toàn tuyệt đối dễ bỏ sót lỗi (ví dụ `htmlspecialchars` đặt trong `<a href="...">` hay `mysqli_real_escape_string` cho số không bọc nháy); ngược lại, kiểm tra bằng nhánh điều kiện (`in_array`) dễ gây FP nếu thiếu *control dependency*.
- **`H4` Đứt vết luồng liên hàm, liên tệp & `include` động:** Nhiều công cụ/cấu hình nhẹ (như Semgrep CE chỉ phân tích *intrafile*) không theo dấu được dữ liệu truyền qua `include`/`require`, hàm nhiều tầng hoặc dữ liệu gián tiếp qua DB/session.
- **`H5` Đánh đổi *Soundness* vs *False Positive* (*Soundiness*):** Để không bỏ sót (*sound*), phân tích tĩnh phải xấp xỉ dư dẫn tới ngập cảnh báo giả (Pixy 2006 ghi nhận `~50%` FP trên ứng dụng thử nghiệm); ngược lại, để giảm FP, công cụ buộc phải cắt bỏ các nhánh động (*soundy*), chấp nhận sinh FN.
- **`H6` Hệ quả thực tế & biến thiên theo kịch bản:** Phỏng vấn thực địa (ICSE 2013) và thực nghiệm chuẩn trên `134` plugin WordPress (IEEE TR 2018) cho thấy tỷ lệ FP cao làm lập trình viên mất niềm tin và không có một công cụ SAST PHP nào vượt trội đồng đều trên mọi kịch bản hay mọi loại lỗ hổng.

**3. Quan điểm cân bằng cho đề tài:** SAST theo quy tắc vẫn rất mạnh ở tốc độ, tính giải thích rõ ràng (*trace*) và chi phí thấp trên các mẫu chuẩn hóa. Nhiệm vụ `N3a` chỉ ra khoảng trống cụ thể để `N1` kiểm chứng hướng kết hợp tĩnh + học sâu (và xác định rõ phần nào chính pipeline của nhóm cũng phải lọc sang `unknown`).

---

## 2. Bảng tổng hợp 6 nhóm hạn chế của SAST theo quy tắc trên Web/PHP

| Mã & Nhóm hạn chế | Cơ chế phát sinh trên PHP | Hệ quả (FP / FN) | CWE ảnh hưởng | Nguồn tham khảo chính | Ví dụ PHP |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`H1.` Phụ thuộc độ phủ tập quy tắc Source–Sink–Sanitizer** | Công cụ chỉ phát hiện được các API có mặt trong file rule. Hàm wrapper nội bộ, lớp DB tự viết, ORM/helper tùy biến không được đánh dấu làm *Sink* hoặc *Sanitizer*. | **FN** (sót Sink/Source lạ)<br>**FP** (sót Sanitizer tùy biến) | CWE-89, CWE-79, CWE-78 | Dahse & Holz (NDSS 2014); Nunes et al. (IEEE TR 2018) | [Ví dụ 1](#ví-dụ-1--h1-cwe-89-sqli-hàm-wrapper-nội-bộ-và-sanitizer-tự-viết) |
| **`H2.` Biến thể cú pháp & tính động đặc thù của PHP** | PHP có `> 1,200` hàm tích hợp xử lý chuỗi/mảng và nhiều cơ chế động: backtick `` `...` ``, gọi hàm qua chuỗi `$fn(...)`, biến của biến `$$a`, `call_user_func`, magic methods (`__get`, `__call`). | **FN** (không khớp tên Sink)<br>**FP** (xấp xỉ quá rộng) | CWE-78, CWE-89, CWE-79 | Jovanovic et al. (IEEE S&P 2006); Dahse & Holz (NDSS 2014); Livshits et al. (CACM 2015) | [Ví dụ 2](#ví-dụ-2--h2-cwe-78-cmdi-backtick-và-gọi-hàm-động) |
| **`H3.` Thiếu nhạy ngữ cảnh đối với Sanitizer & nhánh điều kiện** | Quy tắc thường gắn nhãn nhị phân (*tainted / clean*) mà không kiểm tra **ngữ cảnh của Sink**: `htmlspecialchars` trong `href`/`<script>`, `mysqli_real_escape_string` cho số nguyên không bọc nháy, `escapeshellcmd` thay `escapeshellarg`, hoặc kiểm tra allowlist bằng `if (in_array(...))`. | **FN** (sanitizer sai ngữ cảnh)<br>**FP** (allowlist qua `if`) | CWE-79, CWE-89, CWE-78 | OWASP XSS/SQLi/CmdI Cheat Sheets; Dahse & Holz (NDSS 2014) | [Ví dụ 3](#ví-dụ-3--h3-cwe-79--cwe-89-sanitizer-đặt-sai-ngữ-cảnh-sink) & [Ví dụ 4](#ví-dụ-4--h3-cwe-78-cmdi-allowlist-bằng-nhánh-điều-kiện) |
| **`H4.` Giới hạn luồng liên hàm, liên tệp & `include` động** | Nhiều công cụ mã nguồn mở (ví dụ Semgrep CE chỉ hỗ trợ *intrafile*) không theo dõi taint qua ranh giới tệp `include`/`require`, autoload lớp OOP, hoặc lưu trữ gián tiếp qua DB/session (*second-order*). | **FN** (đứt đường đi dữ liệu) | CWE-79, CWE-89, CWE-78 | Semgrep Docs (Intrafile vs Cross-file); Jovanovic et al. (2006); Dahse & Holz (2014) | [Ví dụ 5](#ví-dụ-5--h4-cwe-79-xss-truyền-taint-liên-tệp-qua-include) |
| **`H5.` Đánh đổi *Soundness* vs *False Positive* (*Soundiness*)** | Lý thuyết phân tích *sound* thuần túy trên PHP gây bùng nổ trạng thái và FP rất cao (Pixy ghi nhận `~50%` FP). Để thực dụng (*soundy*), công cụ cắt bớt nhánh động hoặc đánh dấu bẩn toàn bộ mảng/chuỗi sau hàm biến đổi (`explode`/`implode`). | **FP** (làm bẩn lan rộng) hoặc **FN** (cắt nhánh động) | CWE-89, CWE-79, CWE-78 | Livshits et al. (CACM 2015); Jovanovic et al. (IEEE S&P 2006) | [Ví dụ 6](#ví-dụ-6--h5-cwe-89-sqli-xử-lý-mảng-và-chuỗi-làm-mất-chính-xác-taint) |
| **`H6.` Rào cản sử dụng thực tế & biến thiên hiệu năng theo kịch bản** | FP cao và thông báo thiếu ngữ cảnh khiến lập trình viên bỏ qua cảnh báo (phỏng vấn 20 lập trình viên tại ICSE 2013). Đánh giá trên `134` plugin WordPress (IEEE TR 2018) cho thấy hiệu năng SAST PHP phụ thuộc mạnh vào kịch bản triển khai và từng CWE mục tiêu. | Giảm độ tin cậy vận hành, tốn công rà soát thủ công | CWE-89, CWE-79, CWE-78 | Johnson et al. (ICSE 2013); Nunes et al. (IEEE TR 2018) | Tổng hợp thực nghiệm (mục tham chiếu 2 & 5) |

---

## 3. Bộ ví dụ PHP minh họa cụ thể theo 3 CWE

### Ví dụ 1 — (`H1`, CWE-89 SQLi): Hàm wrapper nội bộ và Sanitizer tự viết
*(Đề nghị B – Ngô Ngọc kiểm tra và góp ý thêm theo góc nhìn CWE-89)*

```php
<?php
// Trường hợp A: Wrapper truy vấn tự định nghĩa (nguy cơ False Negative)
function run_query(mysqli $conn, string $sql) {
    return $conn->query($sql); // Nếu rule chỉ quét trực tiếp mysqli_query(), dễ bỏ sót ca gọi run_query()
}

$email = $_POST['email'] ?? '';
run_query($conn, "SELECT id FROM users WHERE email = '$email'"); // LỖI SQLi thực tế

// Trường hợp B: Wrapper làm sạch tự định nghĩa (nguy cơ False Positive)
function safe_id($val): int {
    return (int) trim((string) $val);
}

$id = safe_id($_GET['id'] ?? '0');
$conn->query("SELECT name FROM users WHERE id = $id"); // AN TOÀN thực tế nhưng rule mặc định không biết safe_id()
```
- **Loại lỗi:** Trường hợp A gây **FN** nếu rule chỉ liệt kê hàm PHP chuẩn mà thiếu phân tích liên hàm tới wrapper; Trường hợp B gây **FP** nếu thiếu tóm tắt hàm (*function summary*) cho `safe_id()`.
- **Điều kiện ngoại lệ:** Các công cụ taint liên hàm có suy diễn *function summary* (như RIPS thế hệ mới hoặc rule có khai báo tùy chỉnh cho project) vẫn phát hiện được cả hai trường hợp nếu cấu hình đúng.

### Ví dụ 2 — (`H2`, CWE-78 CmdI): Backtick và gọi hàm động trong PHP

```php
<?php
$host = $_GET['host'] ?? '';

// Trường hợp A: Toán tử backtick thực thi lệnh shell tương đương shell_exec()
$out1 = `ping -c 1 $host`;

// Trường hợp B: Gọi hàm gián tiếp qua nối chuỗi tên hàm
$runner = 'shell_' . 'exec';
$out2 = $runner("ping -c 1 " . $host);
```
- **Loại lỗi:** **FN** nghiêm trọng trên các công cụ khớp mẫu đơn giản chỉ tìm danh sách tên hàm `exec`, `system`, `passthru`, `shell_exec`.
- **Vì sao rule-based mắc lỗi:** Toán tử backtick (`` `...` ``) không phải node gọi hàm thông thường trong AST, còn `$runner(...)` đòi hỏi phân giải hằng chuỗi (*constant propagation*) tại thời điểm tĩnh mới biết được đích là `shell_exec`.
- **Điều kiện ngoại lệ:** Bộ phân tích có rule riêng cho node `shell_command_expression` (backtick) bắt được Trường hợp A; tuy nhiên với Trường hợp B nếu tên hàm lấy từ biến cấu hình hoặc điều kiện phức tạp, đa số bộ SAST tĩnh đều bỏ sót (hoặc pipeline của nhóm phải đẩy sang `unknown`).

### Ví dụ 3 — (`H3`, CWE-79 & CWE-89): Sanitizer đặt sai ngữ cảnh Sink
*(Đề nghị B góp ý đối chiếu phần SQLi với `N2b-SQLi`)*

```php
<?php
// Phần A (CWE-79 XSS): htmlspecialchars() dùng sai trong thuộc tính href
$next = htmlspecialchars($_GET['next'] ?? '/', ENT_QUOTES, 'UTF-8');
echo '<a href="' . $next . '">Quay lại</a>'; // Payload "javascript:alert(1)" vẫn kích hoạt XSS

// Phần B (CWE-89 SQLi): mysqli_real_escape_string() dùng sai khi tham số không nằm trong dấu nháy
$id = mysqli_real_escape_string($conn, $_GET['id'] ?? '');
$sql = "SELECT * FROM products WHERE id = $id"; // Payload "1 OR 1=1" không chứa dấu nháy nên không bị chặn
$conn->query($sql);
```
- **Loại lỗi:** **FN** cả ở hai phần nếu rule-based SAST chỉ đánh dấu `htmlspecialchars` là "sanitizer cho XSS" và `mysqli_real_escape_string` là "sanitizer cho SQLi" mà không phân tích ngữ cảnh tại Sink.
- **Điều kiện ngoại lệ:** Một số SAST tiên tiến có quy tắc nhận diện *context-aware* (tách riêng chuỗi trong dấu nháy vs ngoài dấu nháy trong SQL, hoặc kiểm tra thẻ `<a href>` trong template HTML) vẫn có thể cảnh báo được.

### Ví dụ 4 — (`H3`, CWE-78 CmdI): Allowlist qua nhánh điều kiện (Control Dependency)

```php
<?php
$action = $_GET['action'] ?? '';
$allowed = ['status', 'uptime', 'whoami'];

if (!in_array($action, $allowed, true)) {
    http_response_code(400);
    exit('Invalid action');
}

// Đến dòng này, $action chắc chắn chỉ là 1 trong 3 chuỗi hằng vô hại
system($action);
```
- **Loại lỗi:** **FP** trên các công cụ taint chỉ theo dõi *data dependency* thuần túy mà không mô hình hóa tác dụng lọc (*guard / path-sensitivity*) của nhánh điều kiện `if (!in_array(...)) exit;`.
- **Vì sao rule-based mắc lỗi:** Biến `$action` không hề đi qua phép gán lại hay hàm biến đổi chuỗi nào trước khi vào `system($action)`, nên trên đồ thị phụ thuộc dữ liệu thuần túy nó vẫn mang nhãn tainted từ `$_GET['action']`.
- **Điều kiện ngoại lệ:** SAST có phân tích nhạy đường đi (*path-sensitive*) và nhận diện điều kiện bảo vệ (*sanitizer guard*) có thể loại bỏ cảnh báo này.

### Ví dụ 5 — (`H4`, CWE-79 XSS): Truyền dữ liệu liên tệp qua `include`

```php
// File 1: controller.php
<?php
$pageTitle = $_GET['title'] ?? 'Trang chủ';
include __DIR__ . '/views/header.php';

// File 2: views/header.php
<h1><?= $pageTitle ?></h1>
```
- **Loại lỗi:** **FN** đối với các bộ quét hoạt động theo từng tệp độc lập (*intrafile*, như Semgrep CE mặc định). Khi quét `controller.php`, không có Sink `echo`/`<?=` nào; khi quét `views/header.php`, biến `$pageTitle` không thấy Source `$_GET` trong cùng tệp.
- **Điều kiện ngoại lệ:** Các công cụ hỗ trợ phân tích liên tệp toàn dự án (*interfile / cross-file*, như bản Pro của công cụ thương mại hoặc bộ phân giải đường dẫn `include` tĩnh) theo vết được nếu đường dẫn `include` là hằng số; nếu đường dẫn `include $theme . '/header.php'` mang tính động, cả SAST truyền thống lẫn pipeline của nhóm đều gặp giới hạn.

### Ví dụ 6 — (`H5`, CWE-89 SQLi): Biến đổi chuỗi/mảng và đánh đổi độ chính xác

```php
<?php
// Trường hợp A: Biến đổi qua hàm tích hợp / mảng kết hợp
$rawIds = explode(',', $_GET['ids'] ?? '');
$cleanFirst = (int) $rawIds[0];
$extra = $_POST['note'] ?? '';

$payload = ['safe_id' => $cleanFirst, 'raw_note' => $extra];
// Nếu công cụ taint thô đánh dấu bẩn cả mảng $payload khi có một phần tử tainted:
$conn->query("SELECT * FROM logs WHERE id = " . $payload['safe_id']); // Sinh FP vì safe_id đã ép (int)

// Trường hợp B: Đứt taint qua mô phỏng hàm built-in không đầy đủ
$encoded = base64_decode($_GET['q'] ?? '');
$conn->query("SELECT * FROM items WHERE name = '$encoded'"); // Sinh FN nếu công cụ không lan truyền taint qua base64_decode
```
- **Loại lỗi:** Trường hợp A minh họa **FP** do thiếu nhạy phần tử (*field/array-sensitivity*); Trường hợp B minh họa **FN** do không mô hình hóa hết thư viện `> 1,200` hàm tích hợp của PHP (luận điểm trung tâm trong Dahse & Holz, NDSS 2014).
- **Điều kiện ngoại lệ:** Công cụ có *field-sensitive taint tracking* và bảng mô phỏng rộng các hàm tích hợp PHP sẽ giảm đáng kể cả hai lỗi này, nhưng đổi lại chi phí phân tích và bảo trì bộ mô phỏng tăng mạnh.

---

## 4. Đánh giá cân bằng & Liên hệ sang `N1` (`[Nhận định nhóm]`)

Để giữ lập trường khoa học khách quan trong báo cáo nghiên cứu và chuẩn bị đầu vào cho `N1` (của B):

1. **Những điểm SAST theo quy tắc vẫn làm rất tốt (không bác bỏ mù quáng):**
   - Chi phí tính toán thấp, không cần tập dữ liệu lớn để huấn luyện, dễ triển khai vào CI/CD.
   - Cho phép giải thích rõ ràng đường đi *Source → Sink* bằng vị trí dòng mã cụ thể khi quy tắc đã phủ trúng mẫu.
   - Không gặp vấn đề rò rỉ dữ liệu hay học vẹt nhãn như các mô hình học máy nếu chia dữ liệu sai.
2. **Phân tách trung thực phần pipeline của nhóm kế thừa vs phần nghiên cứu cải tiến:**
   - **Phần pipeline của nhóm vẫn chịu chung giới hạn (xử lý bằng nhãn `unknown`):** Với `include` động, gọi hàm qua tên biến (`$fn(...)`), `eval()`, hay hàm sanitizer tùy biến chưa định nghĩa, chính tầng phân tích tĩnh `K + S` của nhóm cũng không thể tự suy diễn mà phải lọc ra nhãn **`unknown`** ngay ở đầu ra truy vết (theo hợp đồng `Finding` trong Plan v3.4).
   - **Phần đề tài trực tiếp nghiên cứu & kiểm chứng (`RQ1`–`RQ4`):** Đề tài tập trung kiểm chứng xem việc kết hợp **ngữ cảnh HTML nhẹ** (giải quyết một phần `H3` cho XSS), **truy vết lát cắt Code Gadget** và **mô hình tuần tự BLSTM / TF-IDF** (giải quyết nhận diện tổ hợp mẫu/ngữ cảnh token trong `Code Gadget` thay vì chỉ quy tắc cứng rời rạc) có thực sự giảm lỗi phân loại trên các ca nhạy cảm của SARD PHP #103 hay không.

---

## 5. Tài liệu tham khảo

1. **Jovanovic, N., Kruegel, C., & Kirda, E. (2006).** *Pixy: A Static Analysis Tool for Detecting Web Application Vulnerabilities.* IEEE Symposium on Security and Privacy (S&P 2006), pp. 258–263. *(Cơ sở cho `H2`, `H4`, `H5` — hạn chế tính động PHP và tỷ lệ `~50%` FP).*
2. **Johnson, B., Song, Y., Murphy-Hill, E., & Bowdidge, R. (2013).** *Why Don't Software Developers Use Static Analysis Tools to Find Bugs?* Proceedings of the 35th International Conference on Software Engineering (ICSE 2013), pp. 672–681. *(Cơ sở cho `H6` — tác động của FP và trình bày cảnh báo tới hành vi lập trình viên).*
3. **Dahse, J., & Holz, T. (2014).** *Simulation of Built-in PHP Features for Precise Static Code Analysis.* Proceedings of the 21st Annual Network and Distributed System Security Symposium (NDSS 2014). *(Cơ sở cho `H1`, `H2`, `H3`, `H4` — vai trò mô phỏng hơn `1,200` hàm tích hợp PHP và xử lý ngữ cảnh).*
4. **Livshits, B., Sridharan, M., Smaragdakis, Y., Lhoták, O., Amaral, J. N., Chang, B.-Y. E., Guyer, S. Z., Khedker, U. P., Møller, A., & Vardoulakis, D. (2015).** *In Defense of Soundiness: A Manifesto.* Communications of the ACM (CACM), 58(2), 44–46. *(Cơ sở cho `H5` — đánh đổi giữa soundness và tính thực dụng trên ngôn ngữ động).*
5. **Nunes, P., Medeiros, I., Fonseca, J. C., Neves, N., Correia, M., & Vieira, M. (2018).** *Benchmarking Static Analysis Tools for Web Security.* IEEE Transactions on Reliability, 67(3), 1159–1175. *(Cơ sở cho `H1`, `H6` — đánh giá trên `134` plugin WordPress cho thấy hiệu năng SAST PHP biến thiên theo kịch bản và CWE).*
6. **OWASP Foundation.** *Cross Site Scripting Prevention Cheat Sheet*, *SQL Injection Prevention Cheat Sheet*, *OS Command Injection Defense Cheat Sheet*. https://cheatsheetseries.owasp.org/
7. **Semgrep Inc.** *Semgrep Documentation — Taint Analysis & Intrafile vs Interfile (Cross-file) Analysis.* https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/ *(Cơ sở minh họa `H4` trên công cụ hiện đại).*
8. **Nhóm NCKH (2026).** *Kế hoạch thực hiện đề tài NCKH — Xây dựng hệ thống phát hiện lỗ hổng trên web (Phiên bản 3.4).* Nội bộ repo: [docs/plan/nckh-plan.md](../plan/nckh-plan.md).

---

## 6. Checklist G1 & Phiếu duyệt chéo / Teach-back 8 phút

### 6.1. Tiêu chí hoàn thành G1 (theo `.github/ISSUE_TEMPLATE/research_task.md` & Mục 4.5)

- [x] Có bản tóm tắt 1 trang (`Mục 1`) và bảng tổng hợp 6 nhóm hạn chế `H1`–`H6` (`Mục 2`).
- [x] Mỗi luận điểm đều có nguồn tham khảo học thuật/chính thức (`Mục 5`) và ví dụ PHP cụ thể phủ cả 3 CWE mục tiêu (`Mục 3`).
- [x] Giữ đánh giá khách quan, nêu rõ điều kiện ngoại lệ của từng ví dụ và tách rõ phần hạn chế chính hệ thống nhóm cũng kế thừa (`Mục 4`).
- [ ] Người duyệt (`C – Thế Tài`, cùng `B – Ngô Ngọc` góp ý ví dụ SQLi) đã kiểm tra ví dụ/nguồn, nêu ít nhất 2 câu hỏi phản biện và thực hiện **teach-back 8 phút**.

### 6.2. Phiếu phản biện dành cho Người duyệt (`C – Thế Tài` & góp ý từ `B – Ngô Ngọc`)

**2 câu hỏi chuyển tiếp cho Tài & Ngọc kiểm tra chéo:**
1. *(Gửi C – đối chiếu `N3b–N3d` và `N4`):* Trong bảng khảo sát các công cụ/nghiên cứu SAST Web của C, có công cụ PHP nào xử lý tốt `H3` (ngữ cảnh HTML/SQLi) nhưng vẫn vấp `H4` (liên tệp) để nhóm dùng làm đối chứng dẫn chứng bổ sung trong báo cáo Bậc 2 không?
2. *(Gửi B – rà soát Ví dụ 1 và Ví dụ 3 phần SQLi):* Các ví dụ `run_query()` và `mysqli_real_escape_string` ngoài dấu nháy đã khớp với quy ước bảng `N2b-SQLi` của B chưa?

**Ghi chú của Người duyệt (`C – Thế Tài` — *Điền tối thiểu 2 điểm chưa rõ trước buổi họp duyệt*):**
1. `[Người duyệt điền câu hỏi/điểm chưa rõ #1]`
2. `[Người duyệt điền câu hỏi/điểm chưa rõ #2]`
