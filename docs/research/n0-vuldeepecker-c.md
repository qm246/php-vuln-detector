# N0 — Phân tích bài báo gốc VulDeePecker (NDSS 2018) trong bài toán mã nguồn C

## Thông tin nhiệm vụ & Trạng thái

- **Mã nhiệm vụ:** `N0` — *Vì sao VulDeePecker được lựa chọn cho bài toán mã nguồn C?* (Luồng nghiên cứu bổ sung của nhóm, tiền đề cho `N1` và `N2a`)
- **Chủ trì:** A – Q.Minh
- **Phối hợp:** B – Ngô Ngọc (rà soát kỹ thuật & liên hệ `N2a`/`N1`), C – Thế Tài (góp ý phạm vi tài liệu)
- **Người duyệt (Tháng 11 theo chuyên môn):** B / C *(trọng tâm B duyệt kỹ thuật)*
- **Trạng thái:** `Hoàn thiện v1.0` — Sẵn sàng bàn giao duyệt chéo `G1` *(toàn bộ số liệu Table I–VI và cấu hình Section IV-A đã đối chiếu theo `arXiv:1801.01681` / NDSS 2018)*
- **Tài liệu liên kết:** [Kế hoạch NCKH v3.4](../plan/nckh-plan.md) · [Danh mục nghiên cứu tháng 11 (`G1`)](README.md) · [Quy tắc đóng góp](../../CONTRIBUTING.md)

> [!IMPORTANT]
> **Ranh giới phạm vi của `N0` (theo Mục 4.1A, 4.5 và 4.6 của Kế hoạch NCKH v3.4):**
> 1. Chỉ phân tích bài báo gốc VulDeePecker trong bối cảnh bài toán mã nguồn C/C++.
> 2. Tách bạch rõ **`[Bằng chứng bài báo gốc]`** với **`[Nhận định / câu hỏi mở của nhóm]`**; không tự suy diễn dữ liệu ngoài văn bản gốc.
> 3. **Không** khẳng định VulDeePecker vượt trội mọi công cụ hay mọi mô hình khác.
> 4. **Không** triển khai các bước kỹ thuật trên C (gán nhãn, ký hiệu hóa, vector hóa, huấn luyện/đánh giá trên C hay Control Dependency — thuộc nhánh kỹ thuật riêng ngoài phạm vi tháng 11).
> 5. **Không** làm thay `N2a` (bảng đối chiếu chi tiết C/C++–PHP của B) hay `N1` (luận chứng tổng hợp cho PHP/Web của B); chỉ bàn giao đầu vào có cấu trúc.

---

## 1. Bản tóm tắt 1 trang (Executive Summary — chuẩn bị duyệt chéo G1)

**Câu hỏi định hướng:** Trong bối cảnh phát hiện lỗ hổng mã nguồn C/C++, bài báo *VulDeePecker* (Li et al., NDSS 2018) giải quyết vấn đề gì, khác biệt ra sao so với các hướng được chính bài báo đề cập/đối chiếu, và căn cứ nào giải thích chuỗi lựa chọn *Key Point → Slicing → Code Gadget → BLSTM*?

**1. Vấn đề bài báo đặt ra trên C/C++ và 2 nguyên tắc thiết kế:**
- Các hướng phát hiện lỗ hổng trước đó phụ thuộc nặng vào chuyên gia viết luật/đặc trưng thủ công (tốn công, chủ quan, tỷ lệ bỏ sót FNR cao) hoặc đối sánh độ tương đồng mã nguồn (FPR thấp nhưng FNR rất cao khi mã bị sửa đổi cấu trúc).
- Để đưa bài toán phân tích mã nguồn C/C++ sang học sâu mà không xử lý thô toàn bộ file/hàm, nhóm tác giả đề xuất **2 nguyên tắc thiết kế (Guiding Principles)**:
  - **Guiding Principle 1:** Biểu diễn chương trình ở dạng trung gian bảo toàn quan hệ ngữ nghĩa giữa các phần tử trước khi vector hóa.
  - **Guiding Principle 2:** Biểu diễn ở độ mịn nhỏ hơn mức tệp hay mức hàm (*fine-grained*), giúp mô hình tập trung vào vùng mã liên quan trực tiếp và định vị vị trí lỗ hổng.

**2. Chuỗi lựa chọn cốt lõi của VulDeePecker:**
```text
Key Point (lời gọi hàm thư viện/API)
  → Data-dependency Slicing (backward + forward slice quanh đối số)
  → Code Gadget (các dòng liên quan ngữ nghĩa, không nhất thiết liên tiếp)
  → Làm sạch & Ký hiệu hóa (xóa comment, chuẩn hóa VARi / FUNi)
  → Word2Vec + chuẩn hóa độ dài τ = 50
  → Mạng BLSTM (học ngữ cảnh tuần tự hai chiều trước và sau Key Point)
```

**3. Tóm tắt bằng chứng thực nghiệm từ bài báo gốc:**
- Xây dựng bộ **Code Gadget Database (CGD)** từ NVD và SARD gồm **61,638** code gadget cho 2 nhóm lỗ hổng: **CWE-119** (Buffer Errors: `39,753` gadget) và **CWE-399** (Resource Management Errors: `21,885` gadget).
- Chọn lọc *Key Point* bằng tri thức chuyên gia (`HY-SEL`, `42,918` gadget) giúp tăng `F1` từ `85.4%` (`HY-ALL`) lên `92.9%` và giảm thời gian phát hiện từ `156.2s` xuống `76.6s`.
- Trên tập `BE-SEL`, VulDeePecker đạt `F1 = 90.5%` (`FPR = 5.7%`, `FNR = 7.0%`), giảm mạnh tỷ lệ bỏ sót và báo động giả so với nhóm rule-based (`Flawfinder`, `RATS`, `Checkmarx`). Trên tập `BE-SEL-NVD`, đạt `F1 = 80.8%` (`FPR = 22.9%`, `FNR = 16.9%`), vượt xa các công cụ clone-based (`VUDDY`, `VulPecker`) về độ phủ (`FNR` của `VUDDY` là `95.1%`).
- Phát hiện **4 lỗ hổng đã được vá âm thầm** (*silently patched*, chưa công bố CVE trong NVD cho sản phẩm mục tiêu) trên các dự án mã nguồn mở thực tế: **Xen**, **Seamonkey**, **Libav**.

**4. Giới hạn cốt lõi và điểm cần thận trọng khi tham chiếu cho đề tài:**
- Bài báo chỉ giải quyết **mã nguồn C/C++**, chỉ xử lý lỗ hổng quanh **lời gọi hàm thư viện/API**, chỉ dùng **data dependency** (chưa có *control dependency*), phụ thuộc vào nhiều heuristic (chọn hàm, gán nhãn, ký hiệu hóa, độ dài `τ = 50`), và có độ chênh hiệu năng rõ rệt giữa mẫu tổng hợp SARD (`FPR = 3.4%`, `F1 = 93.4%`) và mã thực tế NVD (`FPR = 22.9%`, `F1 = 80.8%`).
- Bài báo **không** kiểm chứng đường cơ sở học máy cổ điển (như TF-IDF + Logistic Regression/SVM) trên cùng tập Code Gadget sau ký hiệu hóa, nên chưa tách biệt được phần đóng góp của *Code Gadget* so với phần đóng góp của *BLSTM* — đây là điểm nhóm cần kiểm chứng thực chất trong `RQ3` của đề tài.

---

## 2. Khung phân tích bài báo gốc VulDeePecker (NDSS 2018)

### 2.1. Bài toán C/C++ & Các hướng được chính bài báo đề cập / đối chiếu

| Nhóm phương pháp & đại diện trong bài báo | Hạn chế bài báo nêu `[Bằng chứng bài báo gốc]` | Điểm VulDeePecker giải quyết khác biệt | Lưu ý phản biện của nhóm `[Nhận định nhóm]` |
| :--- | :--- | :--- | :--- |
| **1. Phân tích tĩnh theo quy tắc / mẫu chuyên gia** (*Pattern/Rule-based*: `Flawfinder`, `RATS`, `Checkmarx`) | Phụ thuộc vào tri thức chuyên gia định nghĩa quy tắc/mẫu thủ công; dễ bỏ sót biến thể (`FNR` cao `41.1%–78.9%` trên `BE-SEL`) và sinh nhiều cảnh báo sai (`FPR` `42.2%–44.7%`). | Không viết quy tắc phát hiện lỗ hổng thủ công; chỉ định vị *Key Point* (lời gọi API/thư viện), trích lát cắt luồng dữ liệu thành *Code Gadget* để mô hình BLSTM tự học đặc trưng phân biệt. | Kết quả trên `BE-SEL` phản ánh cấu hình mặc định của các công cụ thời điểm 2018 trên CWE-119; **không được khái quát** rằng mọi công cụ SAST theo quy tắc (hay SAST hiện đại cho Web) đều kém. |
| **2. Phát hiện theo độ tương đồng mã nguồn** (*Code similarity-based*: `VUDDY`, `VulPecker`) | Khả năng phát hiện phụ thuộc vào mức độ trùng lặp/giống nhau với mẫu lỗi đã biết; `FPR` rất thấp (`0.0%–1.9%`) nhưng `FNR` cực cao (`89.8%–95.1%` trên `BE-SEL-NVD`) khi mã nguồn khác cấu trúc hoặc lỗ hổng không đến từ copy-paste. | Học biểu diễn ngữ nghĩa từ chuỗi token đã ký hiệu hóa trên nhiều mẫu lỗ hổng đa dạng, cho phép tổng quát hóa sang các cấu trúc mã chưa từng thấy nguyên văn (`FNR` giảm xuống `16.9%` trên `BE-SEL-NVD`). | Đổi lại độ phủ cao hơn, `FPR` của VulDeePecker trên mã thực tế NVD tăng lên `22.9%`, cao hơn đáng kể so với `VUDDY` (`0.0%`) và so với chính nó trên SARD (`3.4%`). |
| **3. Học máy truyền thống dựa trên đặc trưng thủ công** (*Traditional ML with hand-crafted features*) | Vẫn đòi hỏi chuyên gia con người thiết kế, chọn lọc và trích xuất đặc trưng (ví dụ độ phức tạp mã, tần suất lệnh, cấu trúc AST thủ công) cho từng loại lỗ hổng, làm giảm tính tự động và độ tổng quát. | Dùng *Word2Vec* biến token của Code Gadget thành vector phân tán và mạng *BLSTM* học đặc trưng tuần tự đầu-cuối (*end-to-end*), loại bỏ khâu thiết kế feature vector thủ công. | Bài báo chủ yếu lập luận ở mức định tính so với hướng đặc trưng thủ công, nhưng **chưa chạy đối chứng** một mô hình ML truyền thống (như TF-IDF + LR/SVM) trên chính đầu vào *Code Gadget* đã ký hiệu hóa. |

### 2.2. Căn cứ lựa chọn từng thành phần kỹ thuật (Pha học & Pha phát hiện, Figure 2–3)

| Thành phần | Vai trò trong pipeline VulDeePecker | Căn cứ lựa chọn `[Bằng chứng bài báo gốc]` | Giả định ẩn / rủi ro `[Nhận định nhóm]` |
| :--- | :--- | :--- | :--- |
| **1. Key Point** (*Library / API function calls*) | Neo điểm bắt đầu trích xuất lát cắt vào các đối số của lời gọi hàm thư viện/API (`124` hàm cho CWE-119 và `16` hàm cho CWE-399 ở tập `-SEL`). | Phần lớn lỗ hổng C/C++ như tràn bộ đệm (CWE-119) và quản lý tài nguyên (CWE-399) phát sinh hoặc bộc lộ tại điểm truyền đối số vào hàm thư viện/API (`strcpy`, `memcpy`, `malloc`, `free`...). Giúp thu hẹp không gian tìm kiếm thay vì xét mọi dòng mã. | Bỏ sót hoàn toàn các lỗ hổng **không đi qua** lời gọi hàm thư viện/API chuẩn (ví dụ lỗi logic/toán học thuần hoặc thao tác con trỏ trực tiếp). Đồng thời hiệu quả vẫn chịu ảnh hưởng khi chuyên gia chọn lọc hàm (`-SEL` tốt hơn `-ALL`). |
| **2. Backward & Forward Slicing** (*Data Dependency*) | Từ đối số của *Key Point*, truy vết ngược (*backward*) tìm các câu lệnh tác động tới đối số và truy vết xuôi (*forward*) tìm các câu lệnh chịu tác động từ đối số. | Giữ lại đúng các dòng liên quan tới luồng dữ liệu của *Key Point*, loại bỏ phần mã nhiễu xung quanh trong hàm/chương trình (hiện thực hóa *Guiding Principle 1* & *2*). Prototype gốc dùng *Checkmarx* trích đồ thị phụ thuộc dữ liệu. | **Bỏ qua Control Dependency:** Các điều kiện rẽ nhánh (`if`, `while`, `for`) kiểm tra biên hoặc kiểm tra con trỏ NULL có thể bị cắt bỏ nếu không có cạnh phụ thuộc dữ liệu trực tiếp tới đối số, dẫn đến mất thông tin quyết định mẫu là an toàn hay lỗi. |
| **3. Code Gadget** | Hợp nhất lát cắt ngược và xuôi (có thể ghép qua nhiều hàm nếu cùng luồng dữ liệu) thành một chuỗi dòng mã sắp xếp theo thứ tự. | Là đơn vị trung gian vừa gọn hơn mức hàm/file (giảm nhiễu và chiều dài chuỗi cho RNN), vừa giữ được ngữ cảnh ngữ nghĩa liên hàm của đường đi dữ liệu quanh *Key Point*. | Thứ tự tuyến tính hóa các câu lệnh khi gộp lát cắt từ nhiều nhánh hoặc nhiều hàm có thể làm mất cấu trúc phân cấp; một test case có thể sinh nhiều gadget nhưng nhãn gốc lại gắn theo file/test case. |
| **4. Làm sạch & Ký hiệu hóa** (*Symbolic Representation*) | Xóa comment và ký tự không cần thiết; ánh xạ 1-1 tên biến người dùng → `VAR1`, `VAR2`,... và tên hàm người dùng → `FUN1`, `FUN2`,... theo thứ tự xuất hiện; giữ nguyên hàm API, từ khóa, toán tử. | Tránh mô hình học vẹt tên biến/hàm cục bộ đặc thù của từng dự án hay bộ benchmark, giúp chuẩn hóa từ vựng giữa các chương trình khác nhau. | Nếu xóa comment hoặc ký hiệu hóa không triệt để, mô hình dễ học theo dấu hiệu lộ nhãn (ví dụ tên hàm `CWE119_...` hoặc tên biến gợi ý lỗi/vá trong SARD). Ngược lại, ký hiệu hóa quá mức làm mất tên hàm wrapper tự định nghĩa mang ngữ nghĩa kiểm tra an toàn. |
| **5. Vector hóa** (*Word2Vec + độ dài cố định `τ = 50`*) | Tách token thành chuỗi, huấn luyện/ánh xạ sang vector nhúng *Word2Vec*; cắt bỏ hoặc đệm (padding) để mọi vector gadget có cùng chiều dài `τ = 50`. | Biểu diễn liên tục giữ được sự tương đồng ngữ cảnh token tốt hơn one-hot rời rạc; cố định độ dài `τ` là điều kiện kỹ thuật để đưa theo batch vào mạng hồi quy. | Việc cắt chuỗi tại ngưỡng `τ = 50` có nguy cơ cắt mất đoạn kiểm tra an toàn hoặc phần cấp phát nằm xa *Key Point* trong gadget dài; không gian từ vựng cố định phụ thuộc tập huấn luyện. |
| **6. Mô hình BLSTM** (*Bidirectional LSTM*) | Mạng LSTM hai chiều xử lý chuỗi vector gadget theo cả chiều xuôi và chiều ngược trước khi qua lớp phân loại nhị phân. | Trong một *Code Gadget*, ngữ cảnh quyết định tính an toàn của *Key Point* xuất hiện cả **trước** lời gọi API (cấp phát, gán giá trị, kiểm tra độ dài ở *backward slice*) lẫn **sau** lời gọi API (sử dụng lại, giải phóng, kiểm tra kết quả ở *forward slice*). LSTM thường chỉ đọc một chiều nên dễ suy giảm thông tin từ một phía. | Chi phí huấn luyện cao hơn và đòi hỏi dữ liệu lớn; trên các gadget ngắn và có token chỉ thị rõ (như hàm chuẩn hóa hoặc API đặc trưng), ưu thế của mô hình tuần tự hai chiều so với n-gram/TF-IDF cần được kiểm chứng thực nghiệm thay vì mặc định. |

### 2.3. Ví dụ minh họa khái niệm trên mã C *(Minh họa G1 — không triển khai code C)*

Ví dụ khái niệm dưới đây minh họa cách bài báo biến một hàm C có yếu tố nhiễu thành *Code Gadget* đã ký hiệu hóa quanh Key Point `strcpy`:

**Mã C gốc (giả lập cấu trúc mẫu CWE-119):**

```c
void process_input(char *user_str, int flag) {
    char dest[16];
    int log_count = 0;               // Nhiễu: không liên quan tới đối số của strcpy
    log_count += flag;               // Nhiễu

    /* Kiểm tra độ dài (nhánh điều kiện - Control Dependency) */
    if (strlen(user_str) < sizeof(dest)) {
        strcpy(dest, user_str);      // <--- Key Point (Library/API Call)
    }
    printf("Done: %d\n", log_count); // Nhiễu: không phụ thuộc dữ liệu từ dest/user_str
}
```

**Bước 1 — Đầu ra khái niệm sau `Key Point → Data-dependency Slicing → Code Gadget`:**

```c
void process_input(char *user_str, int flag) {
    char dest[16];
    strcpy(dest, user_str);
```

- *Giải thích:* Các dòng `log_count` và `printf` bị loại bỏ vì không có phụ thuộc dữ liệu tới `dest` hay `user_str`. Tuy nhiên, lưu ý điểm yếu cốt lõi được nêu ở Mục 4.1: câu lệnh `if (strlen(user_str) < sizeof(dest))` chỉ tác động lên `strcpy` qua **quan hệ điều khiển (*control dependency*)**, không làm thay đổi giá trị biến `dest` hay `user_str` qua phép gán nên nếu chỉ bám chặt *data dependency* thuần túy, nhánh kiểm tra an toàn này có nguy cơ bị cắt khỏi gadget, dễ gây cảnh báo sai (*false positive*).

**Bước 2 — Đầu ra sau `Xóa comment & Ký hiệu hóa`:**

```text
void FUN1 ( char * VAR1 , int VAR2 ) { char VAR3 [ 16 ] ; strcpy ( VAR3 , VAR1 ) ;
```

- *Ý nghĩa đối với đề tài:* Tên hàm `process_input` thành `FUN1`, tên biến `user_str`, `flag`, `dest` thành `VAR1`, `VAR2`, `VAR3`, toàn bộ comment bị xóa, trong khi từ khóa (`char`, `void`, `int`), kích thước mảng (`16`) và tên hàm thư viện trọng tâm (`strcpy`) được giữ nguyên. Cơ chế này là tiền đề trực tiếp cho quy tắc bắt buộc xóa toàn bộ comment và ẩn danh tên biến lộ nhãn (ví dụ `$tainted`, `$sanitized`) trong đề tài để tránh rò rỉ nhãn cho cả TF-IDF lẫn BLSTM.

---

## 3. Bằng chứng thực nghiệm của bài báo gốc

> [!NOTE]
> Toàn bộ số liệu bảng biểu và tham số dưới đây được đối chiếu từ ấn bản gốc **Li et al. (NDSS 2018)** / `arXiv:1801.01681` (Table I–VI và Section IV). Các bình luận ý nghĩa là phần phân tích của nhóm.

### 3.1. Bộ dữ liệu Code Gadget Database (CGD — Table I & quy mô tập `-SEL`)

Bài báo tự xây dựng bộ dữ liệu từ **2 nguồn**: **NVD** (các chương trình mã nguồn mở kèm file vá/diff) và **SARD** (NIST Software Assurance Reference Dataset).

| Tập dữ liệu | Loại CWE mục tiêu | Nguồn dữ liệu & Phạm vi API | Tổng Code Gadget | Vulnerable | Non-vulnerable |
| :--- | :--- | :--- | ---: | ---: | ---: |
| **`BE-ALL`** | CWE-119 (Buffer Errors) | NVD (`520` tệp mã nguồn mở + diff) & SARD (`8,122` test case); toàn bộ hàm thư viện/API liên quan | `39,753` | `10,440` | `29,313` |
| **`RM-ALL`** | CWE-399 (Resource Management) | NVD (`320` tệp mã nguồn mở + diff) & SARD (`1,729` test case); toàn bộ hàm thư viện/API liên quan | `21,885` | `7,285` | `14,600` |
| **`HY-ALL`** | CWE-119 + CWE-399 (Hybrid) | Hợp nhất `BE-ALL` + `RM-ALL` | `61,638` | `17,725` | `43,913` |
| **`HY-SEL`** | CWE-119 + CWE-399 (Selected) | Lọc theo tri thức chuyên gia từ quy tắc Checkmarx: `124` hàm cho CWE-119 (`BE-SEL`) và `16` hàm cho CWE-399 (`RM-SEL`) | `42,918` | — | — |

- *Ghi chú nguồn cấu thành `HY-SEL`:* Theo Table III của bài báo, tập `HY-SEL` gồm `33,813` gadget huấn luyện + `9,105` gadget kiểm tra = `42,918` gadget. Bài báo không tách riêng 2 hàng độc lập cho số lượng gadget của `BE-SEL` và `RM-SEL` trong Table I hay Table IV, mà đánh giá trực tiếp `BE-SEL` trong Table V (RQ3) và `HY-SEL` trong Table III–IV (RQ2).

### 3.2. Kết quả theo 3 câu hỏi nghiên cứu (RQ1, RQ2, RQ3 của Li et al. 2018)

#### Cấu hình thực nghiệm & Hyperparameters (Section IV-A)

- **Kiểm định chéo:** 10-fold cross-validation.
- **Chuẩn hóa độ dài chuỗi:** `τ = 50` token trên mỗi vector biểu diễn Code Gadget.
- **Kiến trúc & tối ưu BLSTM:** `300` nút ẩn (*hidden nodes*), `dropout = 0.5`, `batch_size = 64`, `epochs = 4`, tối ưu bằng *minibatch stochastic gradient descent* kết hợp **`Adamax`** với learning rate mặc định `1.0`.

#### RQ1 của bài báo: *VulDeePecker có thể xử lý đồng thời nhiều loại lỗ hổng hay không?* (Table II)

| Tập dữ liệu | FPR (%) | FNR (%) | TPR (%) | Precision (%) | F1 (%) | Ý nghĩa `[Bằng chứng bài báo gốc]` |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`BE-ALL`** | `2.9` | `18.0` | `82.0` | `91.7` | `86.6` | Phát hiện tốt CWE-119 với FPR thấp (`2.9%`), nhưng FNR vẫn còn `18.0%`. |
| **`RM-ALL`** | `2.8` | `4.7` | `95.3` | `94.6` | `95.0` | Đạt hiệu năng rất cao trên CWE-399 (`F1 = 95.0%`) khi số hàm liên quan hẹp hơn. |
| **`HY-ALL`** | `5.1` | `16.1` | `83.9` | `86.9` | `85.4` | Một mô hình đơn lẻ phát hiện đồng thời 2 CWE đạt `F1 = 85.4%`, nhưng `FPR` tăng lên `5.1%` (gần gấp đôi từng tập đơn lẻ). |

#### RQ2 của bài báo: *Tri thức chuyên gia (chọn lọc Key Point, không phải viết đặc trưng) có cải thiện hiệu năng không?* (Table III & Table IV)

**Bảng 3.2a — So sánh hiệu năng phát hiện trên tập hỗn hợp (Table IV):**

| Tập dữ liệu | FPR (%) | FNR (%) | TPR (%) | Precision (%) | F1 (%) | Ý nghĩa `[Bằng chứng bài báo gốc]` |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`HY-ALL`** *(hàm API tự động)* | `5.1` | `16.1` | `83.9` | `86.9` | `85.4` | Chưa có bước lọc hàm API có rủi ro bảo mật cao. |
| **`HY-SEL`** *(chuyên gia chọn Key Point)* | **`4.9`** | **`6.1`** | **`93.9`** | **`91.9`** | **`92.9`** | Giảm mạnh `FNR` từ `16.1%` → `6.1%` và tăng `F1` từ `85.4%` → `92.9%`. |

**Bảng 3.2b — So sánh độ phức tạp thời gian huấn luyện và phát hiện (Table III):**

| Tập dữ liệu | Số gadget Train | Số gadget Detection | Thời gian Train (s) | Thời gian Detection (s) |
| :--- | ---: | ---: | ---: | ---: |
| **`HY-ALL`** | `48,744` | `12,894` | `36,372.2` | `156.2` |
| **`HY-SEL`** | `33,813` | `9,105` | `25,242.3` | `76.6` |

- *Kết luận rút ra cho đề tài:* Học sâu trong VulDeePecker **không loại bỏ hoàn toàn tri thức chuyên gia bảo mật**. Chuyên gia không viết quy tắc phát hiện lỗ hổng, nhưng vẫn đóng vai trò then chốt ở bước chọn danh sách *Key Point* (`124` hàm CWE-119, `16` hàm CWE-399), giúp giảm nhiễu đầu vào, tăng `7.5` điểm % `F1` và giảm một nửa thời gian phát hiện (`156.2s` → `76.6s`).

#### RQ3 của bài báo: *Hiệu quả của VulDeePecker so với các hướng phát hiện khác ra sao?* (Table V)

**Bảng 3.2c — So sánh với công cụ phân tích tĩnh theo quy tắc/mẫu trên tập `BE-SEL`:**

| Hệ thống / Công cụ | Nhóm phương pháp | FPR (%) | FNR (%) | TPR (%) | Precision (%) | F1 (%) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Flawfinder** | Pattern / Rule-based | `44.7` | `69.0` | `31.0` | `25.0` | `27.7` |
| **RATS** | Pattern / Rule-based | `42.2` | `78.9` | `21.1` | `19.4` | `20.2` |
| **Checkmarx** | Pattern / Rule-based (thương mại) | `43.1` | `41.1` | `58.9` | `39.6` | `47.3` |
| **VulDeePecker** | Slicing + Code Gadget + BLSTM | **`5.7`** | **`7.0`** | **`93.0`** | **`88.1`** | **`90.5`** |

**Bảng 3.2d — So sánh với hệ thống dựa trên độ tương đồng mã nguồn trên `BE-SEL-NVD` và `BE-SEL-SARD`:**

| Phân tập | Hệ thống / Công cụ | Nhóm phương pháp | FPR (%) | FNR (%) | TPR (%) | Precision (%) | F1 (%) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`BE-SEL-NVD`** | **VUDDY** | Code similarity (hàm) | **`0.0`** | `95.1` | `4.9` | **`100.0`** | `9.3` |
| **`BE-SEL-NVD`** | **VulPecker** | Code similarity (vá lỗi) | `1.9` | `89.8` | `10.2` | `84.3` | `18.2` |
| **`BE-SEL-NVD`** | **VulDeePecker** | Slicing + Code Gadget + BLSTM | `22.9` | **`16.9`** | **`83.1`** | `78.6` | **`80.8`** |
| **`BE-SEL-SARD`** | **VUDDY / VulPecker** | Code similarity | `N/C` | `N/C` | `N/C` | `N/C` | `N/C` |
| **`BE-SEL-SARD`** | **VulDeePecker** | Slicing + Code Gadget + BLSTM | `3.4` | `5.1` | `94.9` | `92.0` | `93.4` |

- *Ghi chú về `N/C` (Not Capable):* `VUDDY` và `VulPecker` đòi hỏi lỗ hổng gắn với mã CVE hoặc file diff bản vá từ hệ thống thật nên không áp dụng được trên các mẫu tổng hợp SARD (`BE-SEL-SARD`). Đồng thời, đối chiếu giữa hai phân tập của `VulDeePecker` cho thấy độ rơi đáng kể khi đi từ mẫu tổng hợp SARD (`FPR = 3.4%`, `F1 = 93.4%`) sang mã thực tế NVD (`FPR = 22.9%`, `F1 = 80.8%`).

#### Kiểm chứng thực tế trên phần mềm mã nguồn mở (Section IV-D / Table VI)

Áp dụng mô hình đã huấn luyện để quét nhiều phiên bản của 3 dự án C/C++ thực tế (**Xen**, **Seamonkey**, **Libav**), VulDeePecker phát hiện **4 lỗ hổng chưa được công bố cho các phiên bản sản phẩm đó trong NVD** (nhà phát triển đã "vá âm thầm" — *silently patched* ở các bản phát hành sau, dù mẫu lỗi tương ứng từng xuất hiện ở dự án gốc như Qemu/Firefox/FFmpeg):

| Sản phẩm & phiên bản kiểm tra | Tệp mã nguồn liên quan | Hàm thư viện (*Key Point*) | Mã CVE tương ứng ở dự án gốc | Phiên bản được vá âm thầm |
| :--- | :--- | :--- | :--- | :--- |
| **Xen 4.6.0** | `.../qemu-xen/hw/9pfs/virtio-9p.c` | `memcpy` | `CVE-2016-9104` (Qemu) | **Xen 4.9.0** |
| **Seamonkey** *(nhánh Firefox)* | `.../system/gonk/NetworkUtils.cpp` | `snprintf` | `CVE-2015-4517` (Firefox) | **Seamonkey 2.38** |
| **Seamonkey 2.31** | `.../protocol/http/Http2Stream.cpp` | `memset` | `CVE-2015-4513` (Firefox) | **Seamonkey 2.39** |
| **Libav 10.2** | `libavformat/mpegtsenc.c` | `strchr`, `strlen` | `CVE-2014-2263` (FFmpeg) | **Libav 10.4** |

- *Ghi chú đối chứng:* Các công cụ đối chứng trong bài báo gần như bỏ sót cả 4 ca này (chỉ `Flawfinder` phát hiện được 1 ca).

---

## 4. Phạm vi bằng chứng, giới hạn và phân tách nhận định

### 4.1. Giới hạn được chính tác giả bài báo thừa nhận `[Bằng chứng bài báo gốc]`

1. **Chỉ xử lý mã nguồn C/C++:** Phương pháp đòi hỏi mã nguồn đầu vào và thiết kế đường ống phân tích dành riêng cho cú pháp và thư viện C/C++; chưa hỗ trợ mã nhị phân (*binary*) hay ngôn ngữ lập trình khác.
2. **Giới hạn ở *Key Point* là lời gọi hàm thư viện/API:** Chỉ phát hiện được lỗ hổng gắn với đối số của các *library/API function calls*; các lỗ hổng không đi qua lời gọi hàm API (lỗi logic thuần, tràn số nguyên độc lập, thao tác con trỏ trực tiếp) nằm ngoài phạm vi phát hiện.
3. **Chỉ xét *Data Dependency*, chưa có *Control Dependency*:** Khung khái niệm *Code Gadget* cho phép chứa cả phụ thuộc dữ liệu và điều khiển, nhưng hệ thống VulDeePecker 2018 mới cài đặt *data dependency* và bỏ qua *control dependency* (câu lệnh điều kiện `if`/`while`/`for`). *(Chính điểm này tạo động lực cho công trình kế tiếp SySeVR).*
4. **Phụ thuộc nhiều lựa chọn heuristic chưa tối ưu hóa tổng quát:** Cách trích *ground truth label* cho gadget từ diff/metadata, quy ước ánh xạ `VARi`/`FUNi`, ngưỡng cắt/đệm độ dài cố định `τ = 50` và lựa chọn kiến trúc BLSTM đều là các thiết kế thực nghiệm, chưa chứng minh được tính tối ưu phổ quát.
5. **Phụ thuộc công cụ phân tích tĩnh bên thứ ba trong prototype:** Giai đoạn trích xuất lát cắt phụ thuộc dữ liệu dựa vào *Checkmarx* — nghĩa là chất lượng đồ thị phụ thuộc dữ liệu của Checkmarx trở thành nút thắt trần của Code Gadget.
6. **Số lượng CWE kiểm nghiệm còn hẹp:** Thực nghiệm chỉ mới chứng minh trên 2 nhóm lớn là **CWE-119** và **CWE-399**.

### 4.2. Giới hạn phương pháp luận & mối đe dọa tính hợp lệ `[Nhận định phản biện của nhóm]`

1. **Khoảng cách giữa dữ liệu tổng hợp (SARD) và mã thực tế (NVD):** Trên dữ liệu thực tế (`BE-SEL-NVD`), tỷ lệ báo động giả (`FPR`) nhảy vọt từ `3.4%` lên `22.9%` và `FNR` từ `5.1%` lên `16.9%` (`F1` giảm từ `93.4%` xuống `80.8%`). Do đó, chỉ số F1 cao trên bộ SARD **không được phép** suy diễn thành hiệu năng tương đương trên phần mềm thực tế ngoài đời.
2. **Thiếu đường cơ sở học máy đơn giản trên cùng Code Gadget:** Bài báo so sánh VulDeePecker với các công cụ rule-based/clone-based khác hoàn toàn về đầu vào và cơ chế, nhưng **không** đối chứng với một mô hình tuyến tính/thống kê đơn giản (như `TF-IDF + Logistic Regression / SVM`) chạy trên *cùng Code Gadget đã ký hiệu hóa*. Vì vậy, không thể khẳng định phần lớn hiệu quả đến từ *BLSTM* hay thực chất đến từ bước trích *Code Gadget + giữ lại tên hàm API*. Đây là lý do trực tiếp cho `RQ3` của nhóm chúng ta.
3. **Nguy cơ rò rỉ dữ liệu từ biến thể gần giống (*near-duplicate leakage*):** Bộ SARD sinh các ca kiểm thử theo tổ hợp biến thể có cấu trúc rất giống nhau. Nếu chia tập train/test ngẫu nhiên ở mức từng *Code Gadget* (10-fold CV thông thường) mà không nhóm theo họ ca gốc và không khử trùng lặp sau ký hiệu hóa, mô hình có thể đạt điểm cao giả tạo do ghi nhớ mẫu gần trùng.
4. **Bộ công cụ đối chứng (2018) không đại diện cho mọi SAST hiện nay:** Nhóm tác giả chỉ so với `Flawfinder`, `RATS` và `Checkmarx` ở thời điểm 2018 trên C/C++; không thể lấy số liệu này để bác bỏ các công cụ taint analysis hoặc SAST chuyên sâu cho Web/PHP hiện đại.

---

## 5. Đầu vào bàn giao cho `N2a` và `N1` (Cầu nối liên nhiệm vụ)

> Phần này chỉ tổng hợp các giả định của VulDeePecker trên C làm đầu vào câu hỏi cho B (`N2a`, `N1`) và C (`N4`); **không** viết thay nội dung đối chiếu C/C++–PHP của `N2a` hay luận chứng tổng hợp của `N1`.

| Giả định / đặc điểm của VulDeePecker trên C | Câu hỏi cần kiểm chứng khi cân nhắc sang PHP/Web | Nhiệm vụ / RQ tiếp nhận |
| :--- | :--- | :--- |
| *Key Point* là lời gọi hàm thư viện/API (`124` + `16` hàm) | Trong PHP, các điểm nguy hiểm như `echo`, `<?=`, backtick `` `...` `` hay nối chuỗi SQL có phải là lời gọi hàm không, hay là cấu trúc ngôn ngữ đặc thù cần mở rộng khái niệm *Key Point*? | **`N2a`** (B), **`N2b-XSS`** (A), **`RQ1`** |
| Chỉ dùng *Data Dependency* (bỏ *Control Dependency*) | Trong PHP, các cơ chế kiểm tra đầu vào / danh sách cho phép (`if (in_array(...))`) và thoát ngữ cảnh HTML có bị cắt mất nếu chỉ dùng *data dependency*? | **`N2a`** (B), **`RQ2`** |
| Ký hiệu hóa `VARi`/`FUNi` giữ nguyên tên API | Nếu bộ dữ liệu SARD PHP #103 dùng biến lộ nhãn (như `$tainted`, `$sanitized`) hoặc tên hàm chuẩn hóa chuẩn của PHP (`htmlspecialchars`, `mysqli_real_escape_string`), bước ký hiệu hóa có triệt tiêu được rò rỉ nhãn không và TF-IDF có đạt điểm ngang BLSTM trên gadget ngắn không? | **`N1`** (B), **`N4`** (C), **`RQ3`** |
| Dữ liệu SARD + NVD quy mô `61,638` gadget cho 2 CWE | SARD PHP #103 có đủ số lượng mẫu, độ phủ 3 CWE (`CWE-89`, `CWE-79`, `CWE-78`) và metadata sạch để ánh xạ nhãn sang từng *Code Gadget* không? | **`N4`** (C), **`N1`** (B) |
| Trích phụ thuộc dữ liệu qua công cụ có sẵn (Checkmarx) | Khi thay bằng `tree-sitter-php` (grammar `php`), phạm vi truy vết nội hàm / liên hàm / `include` tĩnh khả thi đến đâu mà không sa vào bài toán phân tích động? | **`N2a`** (B), **`N1`** (B) |

---

## 6. Tài liệu tham khảo

### Tài liệu gốc (Primary Source)
1. **Li, Z., Zou, D., Xu, S., Ou, X., Jin, H., Wang, S., Deng, Z., & Zhong, Y. (2018).** *VulDeePecker: A Deep Learning-Based System for Vulnerability Detection.* Proceedings of the 25th Annual Network and Distributed System Security Symposium (NDSS 2018). DOI: `10.14722/ndss.2018.23158` · Preprint: `arXiv:1801.01681`.

### Tài liệu tham chiếu mở rộng & nội bộ (Secondary / Context)
2. **Li, Z., Zou, D., Xu, S., Jin, H., Zhu, Y., & Chen, Z. (2021).** *SySeVR: A Framework for Using Deep Learning to Detect Software Vulnerabilities.* IEEE Transactions on Dependable and Secure Computing (TDSC) *(tham chiếu để kiểm chứng giới hạn thiếu Control Dependency mà tác giả VulDeePecker nêu ra).*
3. **Nhóm NCKH (2026).** *Kế hoạch thực hiện đề tài NCKH — Xây dựng hệ thống phát hiện lỗ hổng trên web (Phiên bản 3.4).* Nội bộ repo: [docs/plan/nckh-plan.md](../plan/nckh-plan.md).

---

## 7. Checklist G1 & Phiếu chuẩn bị duyệt chéo / Teach-back 8 phút

### 7.1. Tiêu chí hoàn thành G1 (theo `.github/ISSUE_TEMPLATE/research_task.md` & Mục 4.5)

- [x] Có bản tóm tắt 1 trang (`Mục 1`) và bảng tổng hợp theo quy ước (`Mục 2`, `Mục 3`, `Mục 5`).
- [x] Đã đối chiếu đầy đủ số liệu bảng I–VI và cấu hình Section IV-A từ bài báo gốc (`arXiv:1801.01681` / NDSS 2018) và tách bạch rõ ràng nguồn bài báo gốc với suy luận của nhóm (`Mục 4`).
- [x] Có ví dụ minh họa cụ thể về cơ chế chuyển đổi từ mã C gốc sang *Code Gadget* đã ký hiệu hóa (`Mục 2.3`, chỉ ở mức khái niệm — không triển khai code C).
- [ ] Người duyệt (`B – Ngô Ngọc`, cùng góp ý của `C – Thế Tài`) đã kiểm tra ví dụ/bảng số liệu, nêu ít nhất 2 câu hỏi phản biện và thực hiện **teach-back 8 phút** ở buổi họp duyệt.

### 7.2. Câu hỏi gợi ý cho buổi Teach-back 8 phút & Phần phản biện của người duyệt

**4 câu hỏi kiểm tra độ hiểu cốt lõi (A/B/C có thể bốc thăm):**
1. Vì sao VulDeePecker chọn **lời gọi hàm thư viện/API** làm *Key Point* thay vì cắt cả hàm hoặc dùng AST toàn bộ chương trình? Điều đó đánh đổi những loại lỗ hổng nào?
2. *Backward slice* và *forward slice* khác nhau ra sao quanh đối số của hàm API, và tại sao bài báo chọn **BLSTM** (hai chiều) thay vì LSTM một chiều?
3. Bằng chứng thực nghiệm nào trong bài báo cho thấy ngay cả với Deep Learning, VulDeePecker vẫn **chưa thoát khỏi tri thức chuyên gia** (`HY-ALL` vs `HY-SEL` trong Table III–IV) và vẫn gặp khó khăn khi chuyển từ **SARD sang mã thực tế NVD** (`BE-SEL-SARD` vs `BE-SEL-NVD` trong Table V)?
4. Tại sao nhóm ta **không** thể lấy nguyên kết quả `F1 = 90.5%` của VulDeePecker để kết luận BLSTM tốt hơn TF-IDF hay tốt hơn mọi SAST theo quy tắc?

**Phiếu phản biện dành cho Người duyệt (`B – Ngô Ngọc` / `C – Thế Tài`) — *Điền tối thiểu 2 điểm chưa rõ trước buổi họp duyệt*:**
1. `[Người duyệt điền câu hỏi/điểm chưa rõ #1]`
2. `[Người duyệt điền câu hỏi/điểm chưa rõ #2]`
