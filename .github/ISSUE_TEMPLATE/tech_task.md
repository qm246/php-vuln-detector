---
name: Tác vụ kỹ thuật (Mô-đun K / S / E)
about: Theo dõi thiết kế, cài đặt và kiểm thử thành phần hệ thống
title: "[Tech] "
labels: []
---

## Phạm vi & Phân công
- **Mô-đun lõi:** <!-- K (Trục A) | S (Trục B) | E / CLI (Trục C) -->
- **CWE liên quan:** <!-- CWE-79 | CWE-89 | CWE-78 | Tất cả -->
- **Cổng mục tiêu:** <!-- G2 / G3 / G4 / G5 / G6 -->

## Mô tả kỹ thuật
<!-- Mô tả yêu cầu, hợp đồng đầu vào/đầu ra liên quan trong contracts/ -->

## Cách kiểm thử & Tiêu chí xong
- [ ] Tuân thủ hợp đồng trong `contracts/` (nếu đổi hợp đồng phải mở PR riêng 3/3 approve).
- [ ] Có ca kiểm thử mẫu nhỏ hoặc unit test chạy qua trên Python 3.11/3.12.
- [ ] Người duyệt theo vòng (`B->A`, `C->B`, `A->C`) đã kiểm tra và nêu ít nhất 2 điểm chưa rõ.
