# Giới hạn hiện tại

Trang này phân biệt tính năng đã có backend với tính năng có thể vận hành trực tiếp trong Dashboard. Không dùng mục API/backend như thể đã có nút UI tương ứng.

## Backend có nhưng chưa có Dashboard

- **Workflow:** API/Worker hỗ trợ definition và run giới hạn; chưa có workflow console, builder hoặc run history UI.
- **Backup:** Worker lập lịch backup PostgreSQL control-plane lên S3-compatible storage và kiểm tra checksum; chưa có backup console/API cho người dùng, policy UI hoặc restore.
- **Agent credentials:** API hỗ trợ xem/revoke credential và tạo re-enrollment token; chưa có giao diện quản trị credential.
- **Audit:** một số thao tác được ghi vào audit table, nhưng chưa có read API hoặc audit viewer.
- **Organization/team:** API hiện đọc organization/member; chưa có UI chuyển organization, mời thành viên hoặc gán role. Endpoint member hiện chỉ đọc danh sách.
- **Onboarding server:** tạo registration token và cài Agent được thực hiện qua API/installer; Dashboard chưa có wizard để tạo token, tải CA hoặc hiển thị lệnh cài.

## UI/API mới hỗ trợ một phần

- Monitor có thể tạo và tắt; chưa sửa hoặc bật lại được.
- Maintenance window trong UI chỉ áp dụng toàn organization, chưa chọn monitor cụ thể.
- Status page UI chỉ chọn một monitor component khi tạo; chưa quản lý danh sách component sau đó.
- Dashboard không hiển thị uptime tổng hợp cho từng monitor; có latency/check history và public status page tính uptime 24 giờ.

## Chưa implement hoặc cố ý bị khóa

- Backup/restore dữ liệu managed server hoặc application; restore control-plane và restore test.
- Workflow DAG/parallel, schedule trigger, cancellation và Dashboard.
- TOTP 2FA, Google OAuth/OIDC, audit read API, team invitation/role administration.
- Build/deploy từ ZIP hoặc GitHub source; webhook push được xác thực nhưng chưa kích hoạt deployment.
- PR Preview tự động; vẫn bị khóa cho tới khi build sandbox có quotas, TTL, cleanup và security acceptance tests.
- Full Caddy provisioning tự động; domain UI yêu cầu operator cấu hình Caddy và DNS/ports trên managed host trước.

Xem [Roadmap](../ROADMAP.md) để biết trạng thái chi tiết theo tuần và điều kiện trước khi mở các capability còn bị khóa.
