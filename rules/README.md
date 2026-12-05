# Quy tắc phát hiện (`rules/`)

**Chủ trì:** Thành viên A – Q.Minh (Mô-đun lõi `K`)

Theo Mục 2.3 của [Kế hoạch NCKH v3.4](../docs/plan/nckh-plan.md), toàn bộ quy tắc nhận diện Key Point, Source, Sink và Sanitizer được tách thành dữ liệu cấu hình (**YAML hoặc JSON**) độc lập với mã nguồn phân tích để Trục A và Trục B phát triển song song.

Dự kiến triển khai từ tháng 12/2026 (`G2`):
- `cwe79_xss.yaml` (XSS + quy tắc ngữ cảnh HTML)
- `cwe89_sqli.yaml` (SQL Injection)
- `cwe78_cmdi.yaml` (Command Injection — mở rộng ở `G4`)
