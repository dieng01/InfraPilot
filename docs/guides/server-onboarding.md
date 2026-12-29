# Đăng ký server và cài Agent

Agent là tiến trình Linux chạy trên managed server. Agent chủ động kết nối về InfraPilot; Control Plane không cần mở kết nối quản trị vào server.

## Cài đặt qua Dashboard

Đăng nhập Dashboard bằng tài khoản có quyền `server.update`, mở **Servers** rồi chọn **Add server**. Wizard hướng dẫn lần lượt:

1. Đặt tên server và tạo registration token dùng một lần. Token hết hạn sau 15 phút; chỉ hiển thị trong phiên Dashboard hiện tại.
2. Kiểm tra địa chỉ Agent endpoint, tải CA certificate và chuẩn bị installer trên host Linux. Chuyển CA tới host bằng kênh tin cậy, đặt tại `/tmp/control-plane-ca.crt`.
3. Nhập tag Agent đã phát hành, chạy lệnh Dashboard tạo trên host và nhập token tại prompt ẩn của installer. Token không nằm trong lệnh hay shell history.
4. Chọn **Check connection** để làm mới danh sách server. Khi Agent online, mở trực tiếp trang quản lý server.

Nếu wizard báo endpoint dùng `localhost`, hãy cấu hình `AGENT_PUBLIC_URL` và `AGENT_SERVER_NAMES` thành địa chỉ mà host Linux truy cập được, khởi động lại API để certificate TLS có SAN phù hợp, rồi dùng endpoint đó trong wizard. Không tiếp tục cài Agent từ xa bằng địa chỉ loopback. Wizard tải installer đúng theo release tag đã chọn; với cài đặt từ source, VirtualBox NAT hoặc quy trình truyền file tùy chỉnh, sử dụng các bước thủ công bên dưới.

## Điều kiện

- Control Plane đã chạy và có thể truy cập từ managed server qua HTTPS trên port `8443`.
- Managed host chạy Linux 64-bit, `systemd`, kiến trúc `amd64` hoặc `arm64`.
- Có một bản Agent release đã publish; installer tải binary theo version từ GitHub Releases.
- Host có `curl`, `sha256sum`, `openssl` và các tiện ích hệ thống installer yêu cầu.
- DNS/firewall cho phép host phân giải và kết nối tới hostname Control Plane.

## Dành cho VM VirtualBox dùng NAT

Các bước dưới đây giả định Control Plane chạy trên chính máy Windows đang chạy VirtualBox và VM dùng adapter NAT mặc định. Cổng SSH được forward từ host `2222` tới guest `22`; cổng này chỉ dùng để SSH/SCP, không phải địa chỉ Agent kết nối về Control Plane.

1. Trong VM, xem gateway NAT:

   ```bash
   ip route | awk '/default/ {print $3; exit}'
   ```

   Với NAT mặc định của VirtualBox, thường là `10.0.2.2`. VM dùng địa chỉ gateway này để gọi Windows host. Nếu Control Plane chạy ở máy khác, hãy dùng hostname/IP mà VM truy cập được thay cho gateway.

2. Trên Windows, sửa `.env` của Control Plane. Giữ lại các hostname hiện có và thêm IP gateway vừa tìm được. Ví dụ:

   ```dotenv
   AGENT_SERVER_NAMES=localhost,api,10.0.2.2
   AGENT_PUBLIC_URL=https://10.0.2.2:8443
   ```

   Khởi động lại API để certificate TLS có SAN phù hợp với địa chỉ Agent:

   ```powershell
   docker compose up -d --force-recreate api
   ```

   Compose phải publish port `8443`; Windows Firewall cũng phải cho phép kết nối từ VM đến port này. Không dùng `localhost` trong `AGENT_PUBLIC_URL`: trong VM, `localhost` là chính VM chứ không phải Windows host.

3. Sau khi hoàn thành mục 2 để tạo token và lưu CA, chuyển installer và CA qua cổng SSH đã forward. Chạy PowerShell từ thư mục gốc InfraPilot:

   ```powershell
   scp -P 2222 .\scripts\install-agent.sh .\control-plane-ca.crt `
     vboxuser@127.0.0.1:/tmp/
   ```

4. Cài Agent theo các bước bên dưới, dùng `10.0.2.2` (hoặc gateway đã tìm được) làm `--server-url`. Sau khi cài, port forwarding SSH không cần thay đổi; Agent tự kết nối outbound đến Control Plane qua port `8443`.

Nếu VM dùng Bridged Adapter hoặc Control Plane không chạy trên Windows host này, không dùng `10.0.2.2` theo ví dụ trên. Hãy dùng địa chỉ Control Plane có thể truy cập từ VM và thêm chính hostname/IP đó vào `AGENT_SERVER_NAMES`.

## 1. Cấu hình hostname Agent endpoint

Trong `.env` của Control Plane, đặt hostname mà Agent sẽ dùng:

```dotenv
AGENT_SERVER_NAMES=control-plane.example.internal,api
AGENT_PUBLIC_URL=https://control-plane.example.internal:8443
```

`AGENT_SERVER_NAMES` được dùng khi tạo server certificate. `AGENT_PUBLIC_URL` xuất hiện trong thông tin registration token. Đảm bảo hostname trỏ về Control Plane và certificate được tạo với đúng tên. Sau khi đổi, khởi động lại API.

Port `8443` là endpoint TLS/mTLS cho Agent, không phải port REST API của Dashboard. Trong Compose mặc định, người quản trị gọi REST API qua Caddy tại port `80`; cấu hình Caddy mẫu chưa bật HTTPS cho Dashboard.

## 2. Tạo registration token và lấy CA

Token chỉ dùng một lần, hết hạn sau 15 phút và chỉ lưu dạng hash ở Control Plane. Cần access token có quyền `server.update`.
Tên server trong token phải trùng với `--server-name` khi cài Agent; dùng `vbox-linux-01` nếu theo ví dụ VirtualBox bên dưới.

```powershell
$ownerPassword = Read-Host "Mật khẩu Owner" -AsSecureString
$loginBody = @{
  email    = "admin@example.internal"
  password = [System.Net.NetworkCredential]::new("", $ownerPassword).Password
} | ConvertTo-Json

$login = Invoke-RestMethod `
  -Method Post `
  -Uri http://localhost/api/v1/auth/login `
  -ContentType application/json `
  -Body $loginBody

$registration = Invoke-RestMethod `
  -Method Post `
  -Uri http://localhost/api/v1/servers/registration-tokens `
  -Headers @{ Authorization = "Bearer $($login.access_token)" } `
  -ContentType application/json `
  -Body '{"server_name":"vbox-linux-01"}'

$registration | Select-Object server_name, agent_server_url, expires_at
[IO.File]::WriteAllText(
  (Join-Path $PWD "control-plane-ca.crt"),
  $registration.ca_certificate_pem,
  [Text.Encoding]::ASCII
)
```

Giữ `$registration.registration_token` trong phiên terminal hiện tại; không ghi token vào file, ticket hoặc log. Gửi token qua prompt installer để tránh đặt token vào command line.

## 3. Chuyển installer và CA đến host

Thay tài khoản, host và version bằng giá trị thật. Khi cài từ GitHub Releases, version phải là tag đã publish, ví dụ `v1.2.3`.

### Cài từ source khi chưa có release

Có thể cross-compile Agent Linux `amd64` trên Windows, sau đó dùng installer với binary cục bộ. Cần Go theo `go.mod`. Chạy PowerShell từ thư mục gốc InfraPilot:

```powershell
$agentVersion = "v0.0.0-local"
$agentBinary = Join-Path $env:TEMP "infrapilot-agent-linux-amd64"
$oldGoos = $env:GOOS
$oldGoarch = $env:GOARCH
$oldCgo = $env:CGO_ENABLED
try {
  $env:GOOS = "linux"
  $env:GOARCH = "amd64"
  $env:CGO_ENABLED = "0"
  go build -trimpath "-ldflags=-X=main.version=$agentVersion" `
    -o $agentBinary .\agent\cmd\agent
  if ($LASTEXITCODE -ne 0) { throw "Agent build failed" }
} finally {
  $env:GOOS = $oldGoos
  $env:GOARCH = $oldGoarch
  $env:CGO_ENABLED = $oldCgo
}
$agentBinaryHash = (Get-FileHash $agentBinary -Algorithm SHA256).Hash.ToLowerInvariant()
$agentBinaryHash
```

Tạo registration token ngay trước khi cài vì token hết hạn sau 15 phút. Chuyển installer, CA và binary qua SSH:

```powershell
scp -P 2222 .\scripts\install-agent.sh .\control-plane-ca.crt `
  $agentBinary vboxuser@127.0.0.1:/tmp/
```

Trong VM, thay `SHA256_FROM_WINDOWS` bằng hash vừa in trên Windows:

```bash
sudo bash /tmp/install-agent.sh \
  --version v0.0.0-local \
  --server-url https://10.0.2.2:8443 \
  --server-name vbox-linux-01 \
  --server-ca-file /tmp/control-plane-ca.crt \
  --agent-binary-file /tmp/infrapilot-agent-linux-amd64 \
  --agent-binary-sha256 SHA256_FROM_WINDOWS
```

Installer xác minh SHA-256 của binary cục bộ trước khi cài. Không dùng tùy chọn `--signature-public-key` cho chế độ này; checksum không thay thế việc chỉ build từ source tin cậy và chuyển file qua SSH.

### Cài từ GitHub Releases

```powershell
$hostTarget = "ops@edge-01.example.internal"
scp .\scripts\install-agent.sh .\control-plane-ca.crt "${hostTarget}:/tmp/"
```

Với VirtualBox NAT, lệnh SCP tương ứng là lệnh `scp -P 2222` ở mục [Dành cho VM VirtualBox dùng NAT](#dành-cho-vm-virtualbox-dùng-nat). Sau khi chuyển file, đăng nhập và chạy installer. Thay `vX.Y.Z` bằng tag Agent đã publish và thay địa chỉ server bằng giá trị `AGENT_PUBLIC_URL` có thể truy cập từ VM:

```bash
ssh vboxuser@127.0.0.1 -p 2222
sudo bash /tmp/install-agent.sh \
  --version vX.Y.Z \
  --server-url https://10.0.2.2:8443 \
  --server-name vbox-linux-01 \
  --server-ca-file /tmp/control-plane-ca.crt
```

Installer hỏi registration token mà không hiển thị ký tự khi nhập. Có thể dùng `INFRAPILOT_REGISTRATION_TOKEN` cho provisioning tự động, nhưng nên truyền qua secret manager thay vì lưu trong script hoặc command history.

Installer kiểm tra OS/architecture, tải binary và `SHA256SUMS` qua HTTPS, đối chiếu SHA-256 rồi đăng ký Agent và bật `infrapilot-agent.service`. Nếu phát hành có detached signature, cung cấp public key bằng `--signature-public-key <path>` để kiểm tra chữ ký manifest bên cạnh checksum.

Sau khi Agent kết nối, mở Servers trong Dashboard và xác nhận trạng thái `online`, hostname, version và `last seen`.

Kiểm tra dịch vụ trên VM nếu server chưa online:

```bash
sudo systemctl status --no-pager infrapilot-agent.service infrapilot-privileged.service
sudo journalctl -u infrapilot-agent.service -n 100 --no-pager
```

Từ VM có thể kiểm tra sơ bộ đường truyền tới Control Plane bằng:

```bash
curl -vk --connect-timeout 5 https://10.0.2.2:8443/
```

Lệnh này chỉ dùng để chẩn đoán kết nối; `-k` bỏ qua kiểm tra certificate và không được thêm vào lệnh cài Agent. Endpoint Agent dùng mTLS nên phép thử này không thay thế việc xác thực Agent. Nếu không kết nối được, kiểm tra port `8443` đã publish, Windows Firewall, `AGENT_PUBLIC_URL`, hostname/IP trong `AGENT_SERVER_NAMES`, rồi tạo token/CA mới nếu đã thay địa chỉ sau khi tạo token.

Nếu Agent báo `certificate has expired or is not yet valid`, đồng bộ đồng hồ VM trước khi thử lại. Ubuntu có thể dùng Chrony thay cho `systemd-timesyncd`; nếu `chrony.service` đang active, chạy:

```bash
sudo chronyc -a makestep
chronyc tracking
chronyc sources -v
date -u
```

Với Chrony, chỉ thử đăng ký lại khi `Leap status` là `Normal` và `sources` có nguồn được chọn (`^*`). Nếu VM dùng `systemd-timesyncd`, bật NTP bằng `sudo timedatectl set-ntp true` và chờ `System clock synchronized: yes`. `timedatectl` có thể vẫn báo `no` khi Chrony đang đồng bộ nhưng `systemd-timesyncd` không được cài; khi đó kiểm tra bằng `chronyc tracking`.

API có thể đã tạo server ở trạng thái `pending` và tiêu thụ token trước khi Agent phát hiện certificate chưa hợp lệ theo giờ VM. Đổi tên bản ghi pending do lần thử thất bại trong Dashboard để phân biệt, tạo token mới và cài lại sau khi giờ đã đồng bộ; token cũ không dùng lại được.

Trong Dashboard, vào **Servers** và mở server để xem metrics CPU/RAM/disk, lịch sử job và inventory. Có thể làm mới inventory service/container; các thao tác service/container được giới hạn theo quyền tài khoản và danh sách thao tác cho phép. Kiểm tra trạng thái job sau mỗi thao tác.

## Quyền của Agent

Agent chính chạy bằng tài khoản `infrapilot` không đặc quyền; operation cần quyền host được chuyển tới privileged helper qua Unix socket riêng. Helper chỉ chấp nhận operation đã allowlist, không cung cấp shell tùy ý. Không cấp Docker socket cho Control Plane.

Nếu SSH của VM đang dùng mật khẩu mặc định hoặc mật khẩu yếu, hãy đổi ngay bằng `passwd` sau khi đăng nhập và ưu tiên cấu hình SSH key. Không ghi mật khẩu SSH hoặc registration token vào tài liệu, script hay command history.

## Cài lại hoặc thu hồi credential

Agent tự gia hạn certificate trước khi hết hạn. API hỗ trợ xem/revoke credential và tạo re-enrollment token, nhưng Dashboard chưa có giao diện cho các thao tác đó. Re-enrollment cần token mới và `--re-enroll`; chỉ thực hiện khi có quyền vận hành phù hợp. Chi tiết endpoint nằm trong [README](../../README.md#go-agent-deliverable-2).

