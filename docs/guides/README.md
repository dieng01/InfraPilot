# InfraPilot Guides

Tài liệu hướng dẫn sử dụng InfraPilot bằng tiếng Việt. Các bước bên dưới mô tả đúng hành vi hiện có; tính năng chưa hoàn thành được ghi rõ, không giả định rằng có giao diện hoặc API chưa được triển khai.

## Bắt đầu

- [Introduction — Giới thiệu](./introduction.md): kiến trúc, đối tượng sử dụng và phạm vi của InfraPilot.
- [Quickstart — Khởi chạy lần đầu](./quickstart.md): chạy Control Plane bằng Docker Compose, tạo tài khoản Owner và đăng nhập Dashboard.

## Hướng dẫn theo tính năng

- [Đăng ký server và cài Agent](./server-onboarding.md): tạo registration token, cấp CA certificate và cài Agent Linux.
- [Triển khai ứng dụng](./application-deployment.md): Docker image, Restricted Compose, biến môi trường, ZIP artifacts, GitHub và custom domain.
- [Monitoring và Logging](./monitoring.md): tạo monitor, tìm log, xử lý incident, maintenance window, notification và status page.
- [Giới hạn hiện tại](./current-limitations.md): phân biệt tính năng đã có, tính năng chỉ có backend và phần chưa được triển khai.

## Tài liệu tham khảo

- [README](../../README.md)
- [Roadmap](../ROADMAP.md)
- [OpenAPI](../openapi/openapi.yaml)
