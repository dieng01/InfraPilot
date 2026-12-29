# Quickstart — Khởi chạy InfraPilot

Hướng dẫn này chạy Control Plane trên máy phát triển bằng Docker Compose. Với Windows, dùng PowerShell và Docker Desktop đã bật Linux containers.

## Yêu cầu

- Docker Desktop hoặc Docker Engine có Docker Compose v2.
- Git và PowerShell.
- Các cổng host `80`, `443` và `8443` không bị dịch vụ khác chiếm dụng. Compose hiện phục vụ Dashboard/API qua HTTP trên port `80`; muốn dùng HTTPS cho Dashboard cần cấu hình TLS/reverse proxy riêng.
- Kết nối Internet để Docker tải image.

Các dịch vụ PostgreSQL, Redis, MinIO và Loki chỉ nằm trên mạng nội bộ của Compose; không cần mở các cổng đó ra Internet.

## 1. Chuẩn bị cấu hình

Tại thư mục gốc repository:

```powershell
Copy-Item .env.example .env
notepad .env
```

`.env.example` dùng thông tin mặc định chỉ dành cho phát triển cục bộ. Trước khi đưa máy ra khỏi môi trường local, thay `JWT_SECRET`, `POSTGRES_PASSWORD`, `MINIO_PASSWORD` bằng giá trị ngẫu nhiên riêng. Khi thay mật khẩu PostgreSQL, cập nhật đồng bộ `DATABASE_URL`; khi thay mật khẩu MinIO, cập nhật `S3_ACCESS_KEY` và `S3_SECRET_KEY`.

Nếu dùng biến môi trường ứng dụng hoặc notification channel, tạo khóa mã hóa 32 byte và lưu chuỗi Base64 vào `DEPLOYMENT_ENCRYPTION_KEY` trong `.env`:

```powershell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
[Convert]::ToBase64String($bytes)
```

Giữ khóa này ổn định và sao lưu riêng khỏi database. Không commit `.env` hoặc khóa vào source control.

## 2. Kiểm tra cấu hình và khởi động

```powershell
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

Compose chạy migrations trước API/Worker. Chờ các service hiển thị trạng thái healthy/completed, rồi kiểm tra API:

```powershell
Invoke-RestMethod http://localhost/api/v1/health
```

Mở Dashboard tại [http://localhost](http://localhost). API health endpoint là `/api/v1/health`; OpenAPI tại `/openapi.yaml`.

Nếu cần xem log khởi động:

```powershell
docker compose logs -f api worker
```

Nhấn `Ctrl+C` để thoát theo dõi log; việc này không dừng các container.

## 3. Tạo tài khoản Owner

Dashboard hiện chưa có trang đăng ký tài khoản. Tạo organization và tài khoản Owner đầu tiên qua API một lần:

```powershell
$password = Read-Host "Nhập mật khẩu mạnh cho tài khoản Owner"
$body = @{
  organization = "InfraPilot Internal"
  email        = "admin@example.internal"
  password     = $password
  name         = "InfraPilot Admin"
} | ConvertTo-Json

Invoke-RestMethod `
  -Method Post `
  -Uri http://localhost/api/v1/auth/register `
  -ContentType application/json `
  -Body $body
```

Chọn mật khẩu riêng; không dùng ví dụ hoặc mật khẩu mặc định ở môi trường chia sẻ. Đăng nhập bằng email/mật khẩu này tại Dashboard. Tài khoản đăng ký đầu tiên của organization nhận role Owner.

## 4. Đăng ký server

Sau khi đăng nhập, mục Servers hiện trạng thái rỗng nếu chưa có Agent. Dashboard chưa có luồng tạo token/cài Agent; tiếp tục theo [hướng dẫn đăng ký server](./server-onboarding.md).

Để Agent từ xa kết nối được, cấu hình `AGENT_SERVER_NAMES` và `AGENT_PUBLIC_URL` trong `.env` bằng hostname mà managed server phân giải được, rồi khởi động lại API:

```powershell
docker compose up -d --force-recreate api
```

Không dùng `localhost` làm địa chỉ Control Plane cho Agent trên máy từ xa. Server certificate phải chứa hostname đó; Agent dùng port `8443`.

## 5. Dừng hoặc gỡ dữ liệu

Dừng stack nhưng giữ dữ liệu persistent:

```powershell
docker compose down
```

**Cảnh báo:** `docker compose down -v` xóa cả volumes chứa PostgreSQL, MinIO, Loki và CA của Agent. Chỉ dùng khi chủ ý xóa toàn bộ dữ liệu local.

## Sau Quickstart

- [Đăng ký server và cài Agent](./server-onboarding.md)
- [Triển khai ứng dụng](./application-deployment.md)
- [Monitoring và Logging](./monitoring.md)
