# N2b-XSS — Bảng tri thức Key Point, Source, Sink, Sanitizer và Ngữ cảnh HTML cho CWE-79 trong PHP

## Thông tin nhiệm vụ & Trạng thái

- **Mã nhiệm vụ:** `N2b-XSS` — *Key Point và đặc trưng XSS/HTML trong PHP (yêu cầu thầy)*
- **Chủ trì:** A – Q.Minh *(phụ trách mô-đun `K` và chuyên đề `CWE-79`)*
- **Phối hợp:** C – Thế Tài (rà soát ví dụ PHP), B – Ngô Ngọc (liên kết ngữ cảnh HTML `text` với mô-đun `S` và đối chiếu `N2b-SQLi`)
- **Người duyệt (Tháng 11 theo chuyên môn):** B – Ngô Ngọc
- **Trạng thái:** `Hoàn thiện v1.0` — Sẵn sàng bàn giao duyệt chéo `G1`
- **Tài liệu liên kết:** [Kế hoạch NCKH v3.4](../plan/nckh-plan.md) · [Danh mục nghiên cứu tháng 11 (`G1`)](README.md) · [Quy tắc đóng góp](../../CONTRIBUTING.md)

> [!IMPORTANT]
> **Ranh giới phạm vi của `N2b-XSS` (theo Mục 2.3, 4.1A và 4.5 của Kế hoạch NCKH v3.4):**
> 1. Tập trung vào **CWE-79 (Cross-Site Scripting)** trong PHP phía server (Reflected và phạm vi Stored/Server-generated HTML), chuẩn hóa bảng tri thức *Key Point – Source – Sink – Sanitizer* theo 5 ngữ cảnh HTML.
> 2. Không triển khai code parser, chưa viết rule YAML/JSON hay sửa tệp hợp đồng trong tháng 11; chỉ chuẩn bị đặc tả tiền đề để A và B chốt định dạng giao tiếp vùng HTML `text` ở đầu tháng 12.
> 3. Mọi nhận định kỹ thuật đều gắn kèm ví dụ PHP minh họa thuộc 3 mức kết luận (`vulnerable`, `sanitized`, `unknown`) theo kiến trúc của đề tài.

---

## 1. Bản tóm tắt 1 trang (Executive Summary — chuẩn bị duyệt chéo G1)

**Câu hỏi định hướng:** *Key Point* và các thành phần *Source – Sink – Sanitizer* của CWE-79 (XSS) được xác định như thế nào trong mã PHP, đặc biệt khi dữ liệu xuất ra các ngữ cảnh HTML khác nhau?

**1. Bản chất CWE-79 theo MITRE & điểm khác biệt lớn nhất so với bài toán C của VulDeePecker:**
- Theo MITRE, **CWE-79** (*Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')*) xảy ra khi ứng dụng web đưa dữ liệu đầu vào chưa được vô hiệu hóa đúng cách vào đầu ra gửi về trình duyệt của người dùng.
- Trong bài toán C/C++ của VulDeePecker (`N0`), *Key Point* chủ yếu là các lời gọi hàm thư viện/API (`strcpy`, `malloc`...). Ngược lại, trong PHP XSS:
  1. **Sink phổ biến nhất là cấu trúc ngôn ngữ** (`echo`, `print`, thẻ in ngắn `<?= ... ?>`) chứ không chỉ là lời gọi hàm.
  2. **Sanitizer không có tính an toàn tuyệt đối mà phụ thuộc ngữ cảnh HTML (context-sensitive):** cùng một hàm `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')` là **an toàn** trong nội dung thẻ (`body`) và thuộc tính có dấu nháy (`attribute_quoted`), nhưng lại **không đủ (vẫn dính XSS)** trong thuộc tính không dấu nháy (`attribute_unquoted`), trong thuộc tính liên kết `href`/`src` (`url` — lọt `javascript:`), hoặc bên trong khối `<script>` / thuộc tính sự kiện `on*` (`script`).

**2. Liên kết với kiến trúc `K + S` của đề tài (Mục 2.3 của Plan v3.4):**
- Bộ phân tích cú pháp `tree-sitter-php` (bắt buộc grammar `php` hỗ trợ trộn thẻ HTML và `<?php ... ?>`) chỉ gom phần HTML nằm ngoài thẻ PHP thành các nút `text` thô, **không tự dựng cây DOM HTML**.
- Do đó, Trục A phải xây dựng **bộ phân tích ngữ cảnh HTML nhẹ** chạy trên vùng `text` bao quanh các *Key Point* `echo`/`print`/`<?=`, phân loại vào 5 ngữ cảnh chuẩn: `body`, `attribute_quoted`, `attribute_unquoted`, `script`, `url`.
- Những trường hợp không đủ căn cứ tĩnh (hàm làm sạch tùy biến không có mã nguồn, `include` động, hàm gọi động, hoặc ngữ cảnh HTML ghép phân mảnh quá phức tạp) được tầng tĩnh `K + S` lọc sang nhãn **`unknown`**, không ép gán bừa `vulnerable` hay `sanitized`.

---

## 2. Bảng tri thức chuẩn hóa Key Point, Source, Sink, Sanitizer (CWE-79)

### 2.1. Bảng Key Point & Sink cho XSS trong PHP

| Nhóm | Cấu trúc / Hàm PHP | Vai trò với XSS | Ghi chú xử lý cho mô-đun `K` và `S` |
| :--- | :--- | :--- | :--- |
| **1. Cấu trúc xuất ngôn ngữ** *(trọng tâm `Key Point`)* | `echo ...`, `print ...`, thẻ in ngắn `<?= ... ?>` | **Sink trực tiếp** — đẩy thẳng chuỗi/HTML về phản hồi HTTP. | Không phải lời gọi hàm thông thường; trong `tree-sitter-php` là nút câu lệnh đặc thù (`echo_statement`, `print_intrinsic`, `php_tag`/`echo_tag`). Cần lấy chuỗi nút `text` HTML liền trước và liền sau để xác định ngữ cảnh. |
| **2. Hàm xuất & kết thúc luồng** | `printf(...)`, `vprintf(...)`, `die(...)`, `exit(...)` *(khi truyền chuỗi)* | **Sink trực tiếp** — xuất nội dung chuỗi định dạng hoặc thông báo lỗi ra luồng HTML. | Với `printf`/`vprintf`, cần theo dõi cả chuỗi format lẫn các đối số truyền vào sau dấu phẩy. Không gộp `exit(0)` (mã thoát số nguyên) thành Sink. |
| **3. Lan truyền & biến đổi chuỗi** *(không phải Sink cuối)* | Nối chuỗi `.` / `.=`, nội suy `"..."`, `sprintf`, `vsprintf`, `implode`, `join`, `heredoc`/`nowdoc` | **Điểm lan truyền (Propagation)** — nối dữ liệu tainted vào biến mới hoặc vào mẫu HTML. | `K` không đánh dấu là Sink độc lập nếu chưa xuất ra phản hồi, nhưng `S` phải truy vết luồng dữ liệu qua các phép ghép chuỗi này. Lưu ý: mẫu HTML bọc quanh biến có thể nằm ngay trong chuỗi của `sprintf`/`echo`. |
| **4. Ngoài phạm vi cốt lõi SARD** *(ghi nhận giới hạn)* | Template engine ngoài (Twig, Blade), `header()`/`setcookie()`, DOM XSS hoàn toàn ở phía JavaScript trình duyệt | **Ngoài lõi phân tích trực tiếp** hoặc thuộc nhóm CWE/tầng khác. | Nếu gặp view ghép qua `include` động hoặc engine ngoài phạm vi truy vết tĩnh → phân loại `unknown` (hoặc ghi chú ngoài phạm vi SARD PHP #103). |

### 2.2. Bảng Source (Nguồn dữ liệu không tin cậy)

| Nhóm nguồn | Biểu thức / Hàm PHP đại diện | Mức tin cậy & Đặc điểm cần lưu ý |
| :--- | :--- | :--- |
| **Superglobal HTTP đầu vào trực tiếp** | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE` | Nguồn tainted mặc định (Reflected XSS). Truy cập qua phần tử mảng (ví dụ `$_GET['name']`) hoặc duyệt mảng. |
| **Metadata tập tin tải lên & Header HTTP** | `$_FILES['...']['name']`, `$_FILES['...']['type']`; các khóa client-controlled trong `$_SERVER` (`HTTP_USER_AGENT`, `HTTP_REFERER`, `HTTP_HOST`, `REQUEST_URI`, `PHP_SELF`, `QUERY_STRING`, `PATH_INFO`) | Cần **phân biệt** các khóa `$_SERVER` do trình duyệt gửi/chi phối (tainted) với biến môi trường nội bộ máy chủ (ví dụ `SERVER_SOFTWARE`, `DOCUMENT_ROOT`). |
| **Luồng dữ liệu HTTP thô** | `file_get_contents('php://input')`, `stream_get_contents(STDIN)`, `getenv('QUERY_STRING')` | Thường dùng trong API hoặc xử lý payload JSON/XML thô; nếu sau đó `echo` lại HTML không escape vẫn gây XSS. |
| **Nguồn lưu trữ / dữ liệu gián tiếp** *(Stored XSS)* | `mysqli_fetch_assoc`, `mysqli_fetch_array`, `PDOStatement::fetch`, `PDOStatement::fetchAll`, `file_get_contents($local_file)` | Trong mô hình phân tích tĩnh bảo thủ, dữ liệu đọc từ DB/file có thể mang payload Stored XSS nếu nguồn ghi vào DB không được tin cậy. Cần đối chiếu thực tế quy ước của SARD PHP #103 ở nhiệm vụ `N4` trước khi chốt trọng số cho tập quy tắc. |

### 2.3. Ma trận 5 Ngữ cảnh HTML × Sanitizer phù hợp & Bẫy thường gặp

| Ngữ cảnh HTML | Ví dụ vị trí Sink | Sanitizer hợp lệ (Safe) | Sanitizer **KHÔNG đủ** / Bẫy hay gặp | Nguy cơ nếu dùng sai |
| :--- | :--- | :--- | :--- | :--- |
| **1. `body`** *(Nội dung thẻ HTML)* | `<div><?= $x ?></div>`<br>`<p><?php echo $x; ?></p>` | • `htmlspecialchars($x, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`<br>• `htmlentities($x, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`<br>• Ép kiểu số: `(int)`, `intval()`, `(float)`, `floatval()`<br>• Allowlist cứng (`in_array($x, [...], true)`) | • `addslashes()` *(không mã hóa `<`, `>`)*<br>• `strip_tags()` khi cho phép thẻ như `<a>`, `<img>` chứa `onload`/`onerror`<br>• Tự viết `str_replace(['<script>'], '', $x)` *(lọt `<SCRIPT>`, `<img onerror=...>`)* | Chèn thẻ HTML tùy ý (`<script>`, `<img onerror=...>`, `<svg onload=...>`). |
| **2. `attribute_quoted`** *(Thuộc tính có dấu nháy `"` hoặc `'`)* | `<input value="<?= $x ?>">`<br>`<input value='<?= $x ?>'>` | • `htmlspecialchars($x, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`<br>• Ép kiểu số / allowlist chặt | • **Bẫy phiên bản PHP (< 8.1 vs ≥ 8.1):** Trước PHP 8.1, `htmlspecialchars($x)` không truyền cờ mặc định dùng `ENT_COMPAT`, chỉ mã hóa `"` mà **bỏ sót `'`** — khiến thuộc tính nháy đơn `<input value='...'>` bị thoát ra ngoài.<br>• Từ **PHP 8.1**, mặc định đổi thành `ENT_QUOTES \| ENT_SUBSTITUTE \| ENT_HTML401`, nhưng theo **OWASP** vẫn phải truyền tường minh `ENT_QUOTES` và `'UTF-8'` để tránh lệ thuộc phiên bản/encoding. | Thoát khỏi dấu nháy thuộc tính (`' onfocus='alert(1)` hoặc `" onmouseover="alert(1)`). |
| **3. `attribute_unquoted`** *(Thuộc tính không có dấu nháy)* | `<input value=<?= $x ?>>`<br>`<div class=<?= $x ?>>` | • Ép kiểu số `(int)`, `intval()`, `(float)`<br>• Allowlist ký tự chữ-số chặt (ví dụ `ctype_alnum($x)` hoặc regex `^[a-zA-Z0-9_-]+$`)<br>• *(Cách sửa tốt nhất: bọc dấu nháy quanh thuộc tính rồi dùng `htmlspecialchars(..., ENT_QUOTES)`)* | • **`htmlspecialchars($x, ENT_QUOTES, 'UTF-8')` KHÔNG ĐỦ!** Lý do: trong thuộc tính không dấu nháy, dấu cách (` `), tab, xuống dòng `/` đều có thể kết thúc giá trị thuộc tính hiện tại và mở thuộc tính sự kiện mới mà không cần tới `"`, `'`, `<`, `>`. | Tiêm thuộc tính sự kiện trực tiếp bằng khoảng trắng: `foo onfocus=alert(1) autofocus`. |
| **4. `script`** *(Bên trong `<script>` hoặc thuộc tính `on*`)* | `<script>var u = "<?= $x ?>";</script>`<br>`<button onclick="fn('<?= $x ?>')">` | • Trong `<script>`: dùng `json_encode($x, JSON_HEX_TAG \| JSON_HEX_AMP \| JSON_HEX_APOS \| JSON_HEX_QUOT)` hoặc truyền qua `data-*` attribute đã `htmlspecialchars(..., ENT_QUOTES)` rồi đọc bằng JS `element.dataset.*` (khuyến nghị hàng đầu của OWASP)<br>• Ép kiểu số `(int)` / `intval()` | • **`htmlspecialchars()` KHÔNG ĐỦ!** Trong `<script>var x = "...";</script>`, payload kiểu `";alert(1);//` hoặc `\"` trong JS string không cần `< >` hay entity HTML. Với `onclick="..."`, trình duyệt **giải mã HTML entity trước rồi mới chạy JS**, nên `&apos;` / `&#039;` vẫn mở khóa được chuỗi JS.<br>• `addslashes()` bỏ sót `</script>` để đóng thẻ trực tiếp. | Thực thi mã JavaScript trực tiếp trong ngữ cảnh `<script>` hoặc event handler. |
| **5. `url`** *(Ngữ cảnh kép: `href`, `src`, `action`, `formaction`)* | `<a href="<?= $x ?>">link</a>`<br>`<a href="/search?q=<?= $x ?>">` | • **Nếu `$x` là giá trị tham số query:** `rawurlencode($x)` hoặc `urlencode($x)` kết hợp `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')` ở lớp HTML bao ngoài.<br>• **Nếu `$x` là toàn bộ URL:** bắt buộc **kiểm tra scheme allowlist** (`http://`, `https://`, hoặc đường dẫn tương đối bắt đầu bằng `/` nhưng không phải `//`) bằng `parse_url()` **kết hợp** `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`. | • **`htmlspecialchars($x, ENT_QUOTES, 'UTF-8')` đứng một mình KHÔNG ĐỦ!** Payload `javascript:alert(1)` hoặc `data:text/html,...` không chứa bất kỳ ký tự đặc biệt HTML nào (`< > " ' &`) nên đi thẳng qua `htmlspecialchars()` nguyên vẹn và chạy JS khi người dùng click. | Thực thi mã qua pseudo-protocol `javascript:` hoặc chuyển hướng độc hại. |

---

## 3. Bộ ví dụ PHP minh họa theo 3 mức kết luận (`vulnerable` / `sanitized` / `unknown`)

### Nhóm A — Có lỗ hổng (`vulnerable`)

**Ví dụ A1 — Reflected XSS trong ngữ cảnh `body` (không có Sanitizer):**
```php
<?php
// Source: $_GET['name'] -> Sink: echo (ngữ cảnh: body)
$name = $_GET['name'] ?? 'guest';
?>
<div class="greeting">Xin chào, <?php echo $name; ?></div>
```
- *Phân tích:* Dữ liệu từ `$_GET['name']` đi thẳng vào `echo` bên trong thẻ `<div>...</div>` mà không qua hàm mã hóa HTML. Payload `<img src=x onerror=alert(1)>` kích hoạt XSS. Kết luận: **`vulnerable`**.

**Ví dụ A2 — Đặt `htmlspecialchars` sai ngữ cảnh `attribute_unquoted`:**
```php
<?php
// Source: $_GET['title'] -> Sanitizer: htmlspecialchars(..., ENT_QUOTES) -> Sink: echo (attribute_unquoted)
$title = htmlspecialchars($_GET['title'] ?? '', ENT_QUOTES, 'UTF-8');
?>
<input type="text" value=<?= $title ?>>
```
- *Phân tích:* Thuộc tính `value=` không được bọc trong dấu nháy. Với payload `abc autofocus onfocus=alert(1)`, không có ký tự nào bị `htmlspecialchars()` đổi dạng, trình duyệt phân tích `onfocus=alert(1)` thành thuộc tính sự kiện mới. Kết luận: **`vulnerable`**.

**Ví dụ A3 — Đặt `htmlspecialchars` sai ngữ cảnh `url` (để lọt `javascript:`):**
```php
<?php
// Source: $_GET['next'] -> Sanitizer: htmlspecialchars(..., ENT_QUOTES) -> Sink: echo (url)
$next = htmlspecialchars($_GET['next'] ?? '/', ENT_QUOTES, 'UTF-8');
?>
<a href="<?= $next ?>">Tiếp tục</a>
```
- *Phân tích:* Chuỗi `javascript:alert(document.domain)` đi nguyên vẹn qua `htmlspecialchars()`. Cần kiểm tra scheme (`http`/`https`) mới an toàn. Kết luận: **`vulnerable`**.

**Ví dụ A4 — Ca nhạy cảm trật tự/biến (`RQ3`) & ngữ cảnh `<script>`:**
```php
<?php
// Ca nhạy cảm biến: sanitize nhầm biến hoặc đặt trong <script>
$raw = $_GET['q'] ?? '';
$clean = htmlspecialchars($raw, ENT_QUOTES, 'UTF-8');
echo "<div>$raw</div>"; // Lỗi: dùng biến $raw chưa làm sạch dù có $clean ở trên
?>
<script>
var keyword = "<?= $clean ?>"; // Lỗi: htmlspecialchars không ngăn thoát chuỗi JS hoặc escape chuỗi \";alert(1);//
</script>
```
- *Phân tích:* Dòng đầu minh họa dạng ca mà cả tập token sau ký hiệu hóa vẫn chứa `htmlspecialchars`, nhưng biến đi vào `echo` lại là biến chưa sanitize (`VAR1` thay vì `VAR2`) — đây là nhóm ca nhạy cảm thứ tự/luồng dữ liệu mà `RQ3` của đề tài cần kiểm chứng giữa TF-IDF (dễ nhầm vì thấy token `htmlspecialchars`) và BLSTM. Dòng `<script>` minh họa `htmlspecialchars` sai ngữ cảnh JS. Kết luận: **`vulnerable`**.

---

### Nhóm B — Đã xử lý an toàn (`sanitized`)

**Ví dụ B1 — An toàn trong ngữ cảnh `body` và `attribute_quoted`:**
```php
<?php
$name = htmlspecialchars($_GET['name'] ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<p>Xin chào, <?= $name ?></p>
<input type="text" value="<?= $name ?>">
```
- *Phân tích:* Truyền tường minh `ENT_QUOTES | ENT_SUBSTITUTE` và bảng mã `'UTF-8'` cho cả thẻ nội dung và thuộc tính có dấu nháy kép/đơn. Kết luận: **`sanitized`**.

**Ví dụ B2 — An toàn trong ngữ cảnh `attribute_unquoted` (ép kiểu hoặc allowlist chặt):**
```php
<?php
$tab = (int) ($_GET['tab'] ?? 1);
$theme = $_GET['theme'] ?? 'light';
if (!in_array($theme, ['light', 'dark'], true)) {
    $theme = 'light';
}
?>
<div data-tab=<?= $tab ?> class="<?= $theme ?>">...</div>
```
- *Phân tích:* `$tab` bị ép sang số nguyên nên không thể chứa khoảng trắng hay ký tự sự kiện; `$theme` qua allowlist chặt (`strict = true`) trước khi in. Kết luận: **`sanitized`**.

**Ví dụ B3 — An toàn trong ngữ cảnh `script` (theo khuyến nghị OWASP):**
```php
<?php
$user = $_GET['user'] ?? '';
$safeAttr = htmlspecialchars($user, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$safeJs = json_encode($user, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
?>
<!-- Cách 1 (khuyến nghị OWASP): truyền qua data-* attribute -->
<div id="app" data-user="<?= $safeAttr ?>"></div>
<script>const userFromDom = document.getElementById('app').dataset.user;</script>

<!-- Cách 2: json_encode đủ 4 cờ JSON_HEX_* -->
<script>const userFromJson = <?= $safeJs ?>;</script>
```
- *Phân tích:* Cách 1 tách dữ liệu khỏi ngữ cảnh thực thi JS; Cách 2 mã hóa toàn bộ `<`, `>`, `&`, `'`, `"` dưới dạng chuỗi thoát Unicode `\u003C`... của JSON hợp lệ trong thẻ `<script>`. Kết luận: **`sanitized`**.

**Ví dụ B4 — An toàn trong ngữ cảnh `url` (Allowlist scheme + HTML encode):**
```php
<?php
$rawUrl = $_GET['url'] ?? '';
$scheme = strtolower((string) parse_url($rawUrl, PHP_URL_SCHEME));
$safeHref = in_array($scheme, ['http', 'https'], true)
    ? htmlspecialchars($rawUrl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
    : '#';
?>
<a href="<?= $safeHref ?>">Liên kết ngoài</a>
```
- *Phân tích:* Chặn triệt để `javascript:`, `data:`, `vbscript:` bằng allowlist scheme (`http`/`https`), sau đó mới HTML-encode thuộc tính `href`. Kết luận: **`sanitized`**.

---

### Nhóm C — Cần kiểm tra thêm / Không đủ căn cứ tĩnh (`unknown` — lọc ở tầng `K + S`)

**Ví dụ C1 — Sanitizer tùy biến nằm ngoài phạm vi định nghĩa có sẵn:**
```php
<?php
require_once $config['lib_path']; // Đường dẫn động, không đọc được thân hàm ở tầng tĩnh
$name = custom_security_filter($_GET['name'] ?? '');
echo "<div>" . $name . "</div>";
```
- *Phân tích:* `custom_security_filter` không nằm trong danh sách Sanitizer chuẩn và tệp chứa định nghĩa của nó được nạp động qua biến `$config['lib_path']`. Không thể khẳng định hàm đó có thoát HTML đúng cách hay chỉ `trim()`. Tầng tĩnh `K + S` gắn **`unknown`**, không đưa vào tập huấn luyện nhị phân.

**Ví dụ C2 — Gọi hàm động / Source hoặc Sink không giải quyết được ở mức tĩnh:**
```php
<?php
$printer = $_GET['fmt'] === 'raw' ? 'printf' : 'my_safe_render';
$printer($_POST['comment']);
```
- *Phân tích:* Tên hàm thực thi được quyết định lúc chạy qua biến `$printer`. Đường đi dữ liệu tới Sink không xác định đơn trị bằng phân tích tĩnh thuần túy → **`unknown`**.

**Ví dụ C3 — Ngữ cảnh HTML bị phân mảnh động khiến bộ phân tích `text` nhẹ không xác định được vị trí:**
```php
<?php
$attrName = build_dynamic_attr(); // Trả về 'href' hoặc 'title' hoặc 'onclick'
echo "<a " . $attrName . "=\"" . htmlspecialchars($_GET['val'], ENT_QUOTES, 'UTF-8') . "\">";
```
- *Phân tích:* Toàn bộ thẻ HTML mở và tên thuộc tính được nối bằng biểu thức PHP bên trong một câu lệnh `echo` duy nhất (nút `text` bên ngoài rỗng). Nếu bộ phân tích ngữ cảnh nhẹ không xác định được đây là thuộc tính `title` (`attribute_quoted` — an toàn), `href` (`url` — lỗi `javascript:`) hay `onclick` (`script` — lỗi XSS), phải gán **`unknown`** thay vì đoán.

---

## 4. Tiền đề thống nhất giao diện vùng HTML `text` với Trục B (chuẩn bị cho Tháng 12)

Theo Mục 2.3 của [Kế hoạch NCKH v3.4](../plan/nckh-plan.md), Trục B (`tree-sitter-php`, grammar `php`) cung cấp vùng HTML thô quanh Sink; Trục A xây dựng bộ phân tích ngữ cảnh HTML nhẹ. Bảng dưới đây tóm tắt đầu vào/đầu ra dự kiến để A và B chốt hợp đồng dữ liệu ở đầu tháng 12 *(chưa chỉnh sửa `contracts/` trong tháng 11)*:

| Thành phần giao tiếp | Bên cung cấp | Mô tả dữ liệu dự kiến |
| :--- | :--- | :--- |
| **Input cho bộ phân tích ngữ cảnh HTML** | **Trục B (`S`)** | • Tọa độ Sink (`file`, `line`, `col`, loại Sink `echo`/`print`/`<?=`)<br>• Chuỗi `preceding_html_text` (nội dung nút `text` thô hoặc cửa sổ ký tự trước thẻ `<?php`/`<?=`) và `following_html_text` (ký tự ngay sau `?>` nếu có)<br>• Phần chuỗi hằng nằm ngay trong đối số của `echo`/`printf` nếu HTML được nối trực tiếp trong PHP |
| **Output trả về cho Finding & Gadget** | **Trục A (`K`)** | • Nhãn `html_context` ∈ `{body, attribute_quoted, attribute_unquoted, script, url, unknown}`<br>• Tên thẻ/thuộc tính phát hiện được (ví dụ `tag="a"`, `attr="href"`, `quote="\""`) để giải thích bằng chứng trong `Finding` và đối chiếu khớp với bảng Sanitizer ở Mục 2.3 |

---

## 5. Tài liệu tham khảo

1. **MITRE Corporation.** *CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting').* Common Weakness Enumeration. https://cwe.mitre.org/data/definitions/79.html
2. **OWASP Foundation.** *Cross Site Scripting Prevention Cheat Sheet.* OWASP Cheat Sheet Series (HTML Body, Attribute, JavaScript, URL & `data-*` attribute encoding rules). https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
3. **The PHP Group.** *PHP Manual — `htmlspecialchars` & PHP 8.1 Backward Incompatible Changes (`ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401` default flags).* https://www.php.net/manual/en/function.htmlspecialchars.php
4. **Nhóm NCKH (2026).** *Kế hoạch thực hiện đề tài NCKH — Xây dựng hệ thống phát hiện lỗ hổng trên web (Phiên bản 3.4).* Nội bộ repo: [docs/plan/nckh-plan.md](../plan/nckh-plan.md).

---

## 6. Checklist G1 & Phiếu duyệt chéo / Teach-back 8 phút

### 6.1. Tiêu chí hoàn thành G1 (theo `.github/ISSUE_TEMPLATE/research_task.md` & Mục 4.5)

- [x] Có bản tóm tắt 1 trang (`Mục 1`) nêu rõ đặc thù Sink ngôn ngữ và tính phụ thuộc ngữ cảnh HTML của PHP XSS.
- [x] Có bảng tri thức đầy đủ `Key Point / Sink`, `Source`, và ma trận `5 ngữ cảnh HTML × Sanitizer` (`Mục 2`), kèm nguồn chuẩn MITRE/OWASP/PHP Manual (`Mục 5`).
- [x] Có bộ ví dụ PHP cụ thể phân đủ 3 mức `vulnerable` / `sanitized` / `unknown` (`Mục 3`), bao gồm ca nhạy cảm trật tự/biến cho `RQ3`.
- [ ] Người duyệt (`B – Ngô Ngọc`, cùng `C – Thế Tài` rà ví dụ PHP) đã kiểm tra các ví dụ, nêu ít nhất 2 câu hỏi phản biện và thực hiện **teach-back 8 phút**.

### 6.2. Phiếu phản biện dành cho Người duyệt (`B – Ngô Ngọc` / `C – Thế Tài`)

**3 điểm gợi ý trao đổi trực tiếp khi duyệt:**
1. Với các mẫu SARD PHP #103 (C rà ở `N4`), dạng Stored XSS (từ `mysqli_fetch_*`/`PDO`) hay dạng ghép chuỗi HTML trực tiếp bên trong `echo "..."` xuất hiện nhiều đến mức nào, để cân chỉnh độ phức tạp của bộ phân tích HTML nhẹ?
2. B có cần thêm dấu hiệu biên kết thúc thẻ `?>` hay cấu trúc AST cụ thể nào của `tree-sitter-php` khi truyền `preceding_html_text` cho Trục A ở đầu tháng 12?

**Ghi chú của Người duyệt (*Điền tối thiểu 2 điểm chưa rõ trước buổi họp duyệt*):**
1. `[Người duyệt điền câu hỏi/điểm chưa rõ #1]`
2. `[Người duyệt điền câu hỏi/điểm chưa rõ #2]`
