# Monitoring và Logging

Mở **Monitoring** trong Dashboard. Khu vực này gồm các tab **Monitors**, **Logs**, **Incidents** và **Operations**.

## Tạo monitor

Chọn loại HTTP/HTTPS, TCP hoặc DNS, nhập target và đặt interval, timeout, retries, expected value (nếu cần) cùng failure threshold. Interval cho phép từ 60 đến 3.600 giây; tối đa 100 monitor đang bật cho mỗi organization.

Probe bị giới hạn ở địa chỉ public; IP private, loopback, link-local, metadata và reserved bị từ chối. DNS được kiểm tra lại trước khi kết nối, và HTTP redirect không được follow. Không dùng monitor để probe các endpoint nội bộ.

Danh sách monitor hiển thị trạng thái, lần check gần nhất; nút History xem các lần check, response và latency. UI hiện hỗ trợ tạo/tắt monitor, chưa hỗ trợ sửa cấu hình hoặc bật lại monitor đã tắt.

## Tìm log tập trung

Tab **Logs** tìm log trong Loki với bộ lọc server, application, environment, deployment, source, level, keyword và khoảng thời gian. Mỗi truy vấn giới hạn trong 24 giờ và tối đa 500 kết quả. Kết quả được tenant-scope và redaction trước khi trả về.

Agent gửi log vận hành, journald của `infrapilot-agent.service` và log của managed containers qua transport đã xác thực. Trong chi tiết **Server**, tab **Services** hỗ trợ lọc inventory theo tên và trạng thái. Tab **Logs** có thể lấy log gần đây của Docker container hoặc systemd service đã có trong inventory; log service được giới hạn một giờ gần nhất, tối đa 200 dòng/64 KiB và redaction trước khi lưu kết quả job. Đây là chức năng riêng, không phải tìm kiếm Loki.

## Incident response

Monitor tự mở incident sau khi vượt failure threshold và tự resolve khi probe phục hồi. Trong tab **Incidents**, người có quyền phù hợp có thể:

- acknowledge hoặc resolve incident;
- gán incident cho thành viên organization;
- thêm ghi chú và xem timeline.

Thông báo được đưa vào queue khi incident thay đổi; việc gửi phụ thuộc notification channel đã cấu hình.

## Maintenance, notification và status page

Trong tab **Operations**:

- Tạo/xóa maintenance window để suppress alert trong khoảng thời gian bảo trì. UI hiện tạo window áp dụng toàn organization; chưa có selector để giới hạn theo monitor.
- Tạo hoặc disable HTTPS webhook, Slack hoặc Teams channel. Endpoint phải là HTTPS hợp lệ; API và Worker cần dùng cùng `DEPLOYMENT_ENCRYPTION_KEY`. Email notification chưa có.
- Tạo và publish public status page; đường dẫn `/status/<slug>` không yêu cầu đăng nhập. UI hiện chọn một monitor làm component khi tạo trang.

Status page chỉ công khai tên component, trạng thái và uptime 24 giờ; không công khai incident summary hay log.

