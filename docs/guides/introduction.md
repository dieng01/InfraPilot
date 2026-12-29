# Introduction — Giới thiệu InfraPilot

InfraPilot là control plane tự lưu trữ để quản trị server và triển khai ứng dụng trong hạ tầng nội bộ. Mục tiêu MVP là hoàn thiện một luồng vận hành cơ bản: đăng ký server, kết nối Agent, xem trạng thái và tài nguyên, triển khai ứng dụng, rồi theo dõi log và health.

InfraPilot dùng Go cho API, Worker và Agent; PostgreSQL lưu dữ liệu nghiệp vụ; Redis đánh thức job; MinIO cung cấp object storage; Loki lưu log; Dashboard được xây dựng bằng Next.js. Docker Compose khởi chạy các dịch vụ control plane.

## Thành phần

- **Control Plane API:** REST API, authentication, RBAC, quản lý server/app và điều phối job.
- **Dashboard:** giao diện Overview, Servers, Deployments, Sessions và Monitoring. Một số tính năng được nhóm thành tab bên trong từng khu vực.
- **Worker:** chạy job bất đồng bộ như deployment, backup theo lịch và workflow.
- **Agent:** cài trên managed Linux server; kết nối ngược về Control Plane qua TLS/mTLS, gửi metrics và thực thi operation trong allowlist.
- **PostgreSQL, Redis, MinIO, Loki và Caddy:** các dịch vụ lưu trữ, điều phối job, artifacts/backups, logs và reverse proxy trong Compose.

## Các khu vực chính trong Dashboard

- **Servers:** metrics CPU/RAM/Disk, services, containers, process/port/firewall inventory, Docker logs, settings và job history.
- **Deployments:** applications/environments, Docker image, Restricted Compose, environment variables, ZIP upload, GitHub repository, domain mapping, deployment logs và rollback.
- **Sessions:** xem session đăng nhập và thu hồi session hiện tại/khác.
- **Monitoring:** monitors và history, centralized logs, incidents, maintenance windows, notification channels và public status pages.

Dashboard hiện chưa có màn hình tạo registration token, workflow, backup, thành viên/role hoặc audit log. Xem [Giới hạn hiện tại](./current-limitations.md) trước khi lập quy trình vận hành dựa trên những mục này.

## Ranh giới bảo mật quan trọng

- Agent kết nối outbound; job chỉ được dispatch tới operation đã đăng ký. Không có shell tùy ý qua Agent.
- Restricted Compose chỉ chấp nhận subset cấu hình an toàn đã định nghĩa và được chuyển thành Docker API calls; không chạy Compose CLI hoặc build tùy ý.
- ZIP artifacts được kiểm tra và lưu riêng tư, nhưng **không được giải nén hay thực thi**.
- GitHub push webhook được xác thực và ghi nhận, nhưng source build/deploy vẫn bị khóa đến khi build sandbox được kiểm thử.
- Monitor HTTP/TCP chỉ được kết nối tới địa chỉ public đã xác thực; redirect không được follow.
- Secrets của deployment và notification cần khóa mã hóa bên ngoài database. Không mất khóa này: giá trị đã lưu sẽ không thể giải mã.
- Backup tự động hiện chỉ bao gồm PostgreSQL của InfraPilot, không bao gồm dữ liệu/volume trên managed server hoặc ứng dụng.

InfraPilot hiện hướng tới MVP nội bộ, không phải nền tảng multi-tenant SaaS có đầy đủ SSO, 2FA, team administration hay disaster recovery. Chi tiết trạng thái theo tuần nằm trong [Roadmap](../ROADMAP.md).
