# Triển khai ứng dụng

Mở **Deployments** trong Dashboard. Wizard hướng dẫn theo ba bước: chọn/tạo application, chọn/tạo environment trên server online, rồi chọn phương thức deploy. Nếu organization đã có application, Dashboard mở thẳng bước chọn environment. Có thể quay lại bước trước bằng thanh tiến trình để đổi lựa chọn.

Ở bước Deploy, các cách triển khai sẵn sàng được nhóm thành hai lựa chọn:

- **Docker image** — phù hợp cho một container từ Docker Hub; đây là lựa chọn mặc định.
- **Restricted Compose** — dùng khi cần nhiều service từ prebuilt Docker Hub images trong subset Compose được hỗ trợ.

GitHub và ZIP được đặt trong phần **Optional: source integrations, environment variables and domains** thay vì trình bày như phương thức deploy đang hoạt động: GitHub hiện chỉ kết nối/ghi nhận webhook, còn ZIP chỉ validate và lưu trữ.

## Docker image

1. Tạo application.
2. Tạo environment và gán vào managed server.
3. Chọn environment, nhập image Docker Hub, container port và tùy chọn host port.
4. Chọn **Deploy image**; theo dõi trạng thái, logs và deployment history trong cùng workspace.

Để smoke-test, có thể dùng image public `hashicorp/http-echo:latest` với container port `5678` và host port `18080`; image trả về `hello-world` tại `/`. Host port được bind vào `127.0.0.1`, không public trực tiếp. Deployment image bỏ toàn bộ Linux capabilities và bật `no-new-privileges`; một số image entrypoint cần quyền như `CAP_CHOWN` (ví dụ `nginx:alpine`) sẽ thoát khi khởi động. Deployment thất bại sẽ thử dọn candidate và khôi phục container trước đó. Rollback tạo deployment mới từ image reference đã deploy thành công; dùng tag bất biến hoặc digest để tránh tag drift.

## Restricted Docker Compose

Compose chỉ hỗ trợ subset giới hạn với prebuilt Docker Hub images. Ví dụ tối thiểu:

```yaml
services:
  web:
    image: nginx:stable
    ports:
      - "8080:80"
```

Không dùng `build`, `command`, volumes/host mounts, `network_mode: host`, privileged mode, inline environment values hoặc port mapping ngoài giới hạn. Hệ thống validate YAML rồi tạo container bằng Docker API; không gọi Docker Compose CLI.

Đây là isolation theo container và giới hạn tài nguyên trên shared host kernel, **không phải VM sandbox** cho mã nguồn không tin cậy. Docker image cache trên host cũng cần được quản trị dung lượng riêng.

## Environment variables và secrets

Chọn environment rồi lưu toàn bộ tập biến dạng JSON, ví dụ:

```json
{
  "NODE_ENV": "production",
  "API_KEY": "replace-with-a-secret"
}
```

Đặt `DEPLOYMENT_ENCRYPTION_KEY` trước khi lưu secrets. Giá trị được mã hóa at rest và Dashboard chỉ hiển thị tên biến sau khi lưu. Lưu ý: host administrator có thể kiểm tra environment của container đang chạy; tính năng xoay khóa hiện chưa được hỗ trợ.

## ZIP artifact

Dashboard cho phép upload, xem metadata và xóa ZIP artifact đã được validate. File được lưu riêng tư trong S3-compatible storage; hiện tại artifact **không được giải nén, build hoặc deploy**. Không tải lên archive chứa nội dung bạn không có quyền lưu trữ.

## GitHub App

Có thể cài GitHub App, chọn repository/branch/environment và liên kết với application khi các biến cấu hình GitHub App đã được thiết lập cho API. Push webhook được xác minh chữ ký và ghi nhận chống replay, nhưng delivery hiện có trạng thái `blocked_sandbox`: hệ thống **không build hoặc deploy source**.

## Custom domain và HTTPS

Mapping domain hiện chỉ hỗ trợ deployment image thành công có host port loopback. Tạo mapping trong Dashboard, thêm TXT record ownership theo challenge hiển thị rồi chọn Verify DNS. Sau khi xác minh, Agent cấu hình route Caddy tới `127.0.0.1:<host_port>`.

Managed host phải được operator cấu hình Caddy trước: Admin API chỉ lắng nghe `127.0.0.1:2019`, HTTP server `srv0` nghe port 80/443, DNS trỏ về host và inbound 80/443 được phép để Caddy cấp HTTPS. Không expose Caddy Admin API ra mạng. Compose services chưa đủ thông tin public target để map domain.

Để test cục bộ trên Windows, có thể thêm alias vào `C:\Windows\System32\drivers\etc\hosts` (mở editor bằng quyền Administrator), ví dụ `127.0.0.1 app.test`, rồi mở SSH tunnel tới host port của deployment và truy cập `http://app.test:18080`. Đây chỉ là alias local để mở ứng dụng qua tunnel; InfraPilot xác minh custom domain bằng DNS TXT record công khai, nên hosts file không xác minh ownership, không tạo route Caddy và không cấp HTTPS.

