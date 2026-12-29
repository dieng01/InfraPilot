# InfraPilot MVP Roadmap

Roadmap này chuyển kế hoạch trong [InfraPilot-Project.txt](../InfraPilot-Project.txt) thành checklist có trạng thái để Agent tiếp tục phát triển theo dependency và theo tuần. Trạng thái phản ánh mã nguồn, migration, API, UI và test hiện có; không đánh dấu hoàn thành chỉ vì một bảng hoặc service đã được khai báo.

## Trạng thái hiện tại

- **Hoàn thành:** Deliverable 1 core (Foundation Repository), Deliverable 2 (Go Agent MVP) và phần lõi Deliverable 3 (Server Management).
- **Hoàn thành gần nhất:** phạm vi Server Management của tuần 3, gồm firewall read-only inventory, các server detail tabs MVP và inventory reliability tests.
- **Hoàn thành một phần:** Docker Hub image deployment, restricted Compose và ZIP artifact upload/validation trong tuần 4; environment variables được mã hóa và manual rollback đã có. Isolated source build, GitHub, domain/HTTPS và PR Preview chưa hoàn thành.
- **Đã bổ sung trong Foundation:** refresh-token rotation/session revocation/password reset, MinIO-backed control-plane PostgreSQL backups, scheduled cleanup and a constrained sequential workflow runner.
- **Hoàn thành một phần:** Backup chưa có restore/restore-test; workflow chưa có DAG/scheduling/cancellation; Agent logs đã được đẩy vào Loki nhưng chưa có collector cho các nguồn khác, search API/UI hay filters.
- **Lưu ý:** backups currently cover only InfraPilot's control-plane PostgreSQL database, not managed servers or application data. Compose includes MinIO, resource limits and configured health checks; operational validation is tracked below.

## Quy ước

- `[x]` Đã triển khai và có kiểm thử hoặc cách xác minh phù hợp.
- `[ ]` Chưa triển khai hoặc chưa đủ điều kiện để coi là hoàn thành.
- `[~]` Có nền tảng/triển khai một phần; các phần thiếu được ghi rõ bên dưới.
- Không chuyển mục sang `[x]` chỉ vì có migration/schema/UI placeholder.
- Các thay đổi có ảnh hưởng hệ thống phải giữ tenant scoping, RBAC, giới hạn dữ liệu/thời gian, audit phù hợp và test regression.

## Tuần 1 — Foundation

**Trạng thái tuần: `[~]` Core, auth lifecycle, durable jobs and Compose hardening are implemented; validate the integrated stack and operational behavior.**

- [x] Monorepo với Go API, Go Worker, Next.js Dashboard, Agent, migrations và OpenAPI.
- [x] PostgreSQL schema/migration runner và Redis service.
- [x] Đăng ký tài khoản nội bộ, email/password login, JWT access token.
- [x] Organization, membership, permission-code RBAC và các role hệ thống cơ bản.
- [x] Ghi job trong PostgreSQL, transactional outbox và Redis làm tín hiệu đánh thức Worker.
- [x] Docker Compose khởi động API, Worker, Dashboard, PostgreSQL, Redis, Caddy và Loki; migration chạy trước API/Worker.
- [x] OpenAPI 3.1 được phục vụ từ API.
- [x] Refresh-token rotation, logout/session revocation, password reset qua SMTP STARTTLS và quản lý session.
- [x] Durable job claim, lease/recovery/retry và Worker dispatch cho Docker image deployment.
- [x] Worker handlers cho backup creation/verification/retention, workflow execution và operational cleanup.
- [x] MinIO/S3-compatible object storage and configurable credentials; the Worker ensures the bucket exists before upload.
- [~] Daily PostgreSQL control-plane backup, checksum verification and default 7-day retention; no restore flow or app/server data backup yet.
- [x] Compose health checks/resource limits and 7-day Loki retention; the running services reported healthy and a real PostgreSQL-to-MinIO backup passed checksum verification.

## Tuần 2 — Server Agent

**Trạng thái tuần: `[~]` Installer and versioned Linux release pipeline implemented; validate service installation on supported managed hosts.**

- [x] Registration token dùng một lần, TTL 15 phút và chỉ lưu hash.
- [x] Agent tạo key/CSR; Control Plane cấp identity certificate và lưu trạng thái credential.
- [x] Agent kết nối outbound qua TLS/mTLS; heartbeat và cập nhật trạng thái server.
- [x] CPU/RAM/Disk/Network metrics bằng gopsutil và lưu vào PostgreSQL.
- [x] Inventory thông tin host cơ bản.
- [x] Allowlisted systemd service operations.
- [x] Docker Engine SDK cho container/image inventory và container actions.
- [x] Allowlist job, schema validation cho payload, timeout và giới hạn kích thước kết quả.
- [~] Installer validates Linux/systemd and amd64/arm64, verifies SHA-256 (and an optional detached signature), registers once, and installs the Agent under a dedicated account with a systemd-activated privileged helper. Release workflow is added; a real managed-host installation remains to be verified.
- [~] Agent chạy dưới dedicated `infrapilot` user; privileged systemd-activated helper dùng Unix socket có group permission và chỉ dispatch các operation allowlisted. Cần xác minh cài đặt/service permissions trên Linux host thực tế.
- [x] Automatic certificate renewal, generation rotation, single/all credential revocation, same-server re-enrollment, tenant scoping, RBAC and audit events. Real-host recovery and release validation remain operational checks.
- [x] Bounded mTLS log batch transport for Agent operational logs; redact structured attributes/messages on the Agent and redact again before Loki ingestion. Journald and arbitrary container-log collection remain future work.

## Tuần 3 — Server Management

**Trạng thái tuần: `[x]` Server Management MVP hoàn thành; centralized logging và monitoring nâng cao vẫn thuộc tuần 5.**

- [x] Organization-scoped server list/detail, trạng thái Agent và last-seen.
- [x] Metrics history, CPU/RAM/Disk charts và refresh định kỳ trên Dashboard.
- [x] Service inventory và start/stop/restart/enable/disable qua Agent.
- [x] Docker container inventory và start/stop/restart qua Agent.
- [x] Job history theo server và lưu container inventory.
- [x] Process inventory read-only: snapshot tối đa 500 entries, API/PostgreSQL/Dashboard, giới hạn thời gian và báo trạng thái truncated.
- [x] Listening TCP/UDP ports: thu thập có giới hạn qua Agent, lưu snapshot, API read-only và Dashboard.
- [x] Firewall read-only inventory: fixed UFW/firewalld commands, trạng thái/rules có giới hạn, unsupported/unavailable minh bạch và lỗi quyền được surface.
- [x] Server detail tabs cho ports/network/firewall/logs/settings: Network thể hiện cumulative counters; Logs giới hạn ở Docker logs; Settings cho phép đổi display name theo RBAC/audit.
- [x] Inventory reliability tests cho Agent lease/disconnect, snapshot rỗng/lớn, tenant scoping và lỗi permission hệ thống/firewall.

## Tuần 4 — Application Deployment

**Trạng thái tuần: `[~]` Docker Hub image, restricted Compose, private ZIP artifacts và GitHub App/webhook ingestion đã có; source execution và domain/HTTPS routing chưa mở.**

- [x] Tạo Application/Environment API, RBAC, tenant-scoped data và Dashboard.
- [x] Durable deployment/job state, idempotency, lease/reconciliation và Worker dispatch.
- [x] Docker Hub image deploy qua Agent: pull, run, bind host port vào loopback và ghi deployment result.
- [x] Health check; khi deploy lỗi, dọn candidate và thử khôi phục managed container trước đó.
- [x] Environment variables và runtime secrets: AES-GCM mã hóa at rest bằng khóa ngoài DB; chỉ gửi cho Agent/job/environment khớp qua mTLS; values không được đọc lại qua API và được redaction khỏi lỗi deployment. Key rotation chưa có.
- [x] Restricted Compose deploy: YAML subset được validate rồi chuyển thành Docker API requests; không chạy Compose CLI/build. Chỉ prebuilt Docker Hub images, tối đa 8 service, một TCP loopback port/service, internal network, non-root UID, read-only rootfs, drop capabilities, no-new-privileges, giới hạn mỗi container 512 MiB/1 CPU/128 PIDs, 64 MiB tmpfs, storage quota 1 GiB, image pull tối đa 1 GiB/image và 2 GiB/deployment, timeout 2 phút. Deployment fail-closed nếu Docker daemon không hỗ trợ storage quota. Docker image cache tổng thể vẫn cần giới hạn/vận hành ở cấp host.
- [x] ZIP upload qua API multipart, private S3-compatible object storage và tenant-scoped metadata; xác minh ZIP signature/central directory/CRC, tên file, MIME, path traversal, duplicate paths, special/symlink/encrypted files, compression ratio, file count, compressed size, per-file và aggregate expanded size. Có SHA-256, idempotency, list/delete APIs, quota 100 artifact/1 GiB per application và Dashboard. Không extract/execute hoặc malware-scan archive.
- [ ] Dùng ZIP artifact làm nguồn build/deployment chỉ sau khi có build sandbox độc lập với CPU/RAM/disk/time/network quotas, cleanup và kiểm thử security; upload hiện chỉ lưu artifact đã validate.
- [~] GitHub App installation/repository binding via App JWT and short-lived installation tokens; one-time setup state, HMAC-SHA256 raw-body verification, bounded webhook payloads, delivery/commit replay protection, installation suspension/removal handling. Matching push events are recorded as `blocked_sandbox`; they do not execute or deploy repository source until isolated build execution and cleanup pass security tests.
- [x] Deployment logs, detail/history.
- [x] Manual rollback API/UI tạo deployment mới từ image reference của deployment thành công trước đó, có tenant/RBAC checks, idempotency key và audit event; cần dùng immutable tag/digest để tránh tag drift.
- [x] Domain mapping MVP: DNS TXT ownership challenge, tenant-scoped image deployment mapping, and allowlisted Agent Caddy Admin API route apply/removal to loopback-only host ports; automatic HTTPS requires operator-provisioned per-host Caddy on `127.0.0.1:2019`, `srv0` listeners on ports 80/443, public DNS and reachable ports.
- [ ] **Blocked:** keep PR Preview disabled until source-build execution has real isolation, CPU/RAM/disk/time/network quotas, TTL enforcement, cleanup, and security acceptance tests. Policy validation tests alone are not sufficient; full preview automation remains a later phase.

**Ranh giới bảo mật đã chọn:** Compose MVP chỉ nhận prebuilt images và được chuyển đổi qua allowlist thành Docker API calls; không chạy `docker compose`/build tùy ý, host mounts, host networking, inline environment values hay privileged containers. Đây là giới hạn container trên shared host kernel, không phải VM/sandbox bảo vệ khỏi hostile kernel exploits. ZIP/GitHub source build không được bật trước khi có sandbox build được kiểm thử. Caddy routing runs on each managed host through a narrowly allowlisted operation and only proxies to `127.0.0.1:<host_port>` after DNS TXT verification. Domain mapping for Compose services is intentionally unsupported until an explicit, safe public-service target exists.

## Tuần 5 — Monitoring & Logging

**Trạng thái tuần: `[x]` Monitoring & Logging MVP hoàn thành; chỉ nhận probe public targets và notification qua HTTPS webhook (không có email delivery).**

- [x] Monitor HTTP/HTTPS, TCP và DNS chạy độc lập với Agent; probe public targets, pin DNS results, chặn private/reserved IP và không follow redirects.
- [x] Cấu hình interval/timeout/expected status hoặc DNS value, retries, failure threshold và response time.
- [x] Lưu check history 30 ngày, hiển thị latency/uptime và trạng thái trên Dashboard.
- [x] Agent gửi log batch có giới hạn/redaction; privileged collector đọc riêng journald của InfraPilot Agent và log của managed Docker containers.
- [x] Loki search tenant-scoped với server/application/environment/level/time/keyword/deployment filters và bounds cho query/results.
- [x] Incident lifecycle OPEN → ACKNOWLEDGED → RESOLVED, timeline, assignment, notes và recovery tự resolve.
- [x] Incident mở sau failure threshold; maintenance windows organization-wide hoặc theo monitor suppress alert.
- [x] Encrypted HTTPS webhook/Slack/Teams delivery với retry/backoff và secret redaction; email delivery chưa có.
- [x] Public status page MVP với health/24-hour uptime, không cần subscription system.

## Tuần 6 — Backup & Recovery

**Trạng thái tuần: `[~]` Scheduled control-plane PostgreSQL backup to MinIO is implemented; restore and managed data remain unimplemented.**

- [x] Cấu hình MinIO S3-compatible storage, bucket initialization and connectivity checks.
- [~] Daily control-plane PostgreSQL backup and configurable retention (7 days by default); no policy UI or weekly schedule.
- [~] Database dump via `pg_dump`; application files, managed server databases, volumes and configs are not included.
- [ ] Không copy trực tiếp data directory của database đang chạy.
- [~] Checksum/metadata, streamed S3 upload and post-upload checksum verification; archive encryption is not configured.
- [x] Upload to external object storage, verify checksum and persist backup run state.
- [ ] Restore về server gốc và server khác với permission/audit rõ ràng.
- [ ] Test restore vào môi trường tạm; lưu kết quả kiểm chứng, không coi backup thành công là restore thành công.
- [ ] Integration/failure tests for storage outage, partial upload, checksum mismatch, disk exhaustion and retries.

## Tuần 7 — Workflow Automation

**Trạng thái tuần: `[~]` Sequential allowlisted workflow definitions/runs are implemented; advanced orchestration remains.**

- [~] Workflow definitions and a limited step registry exist; only manual execution, no arbitrary shell, versioning or triggers.
- [ ] DAG validation: unique IDs, dependency and cycle checks; current implementation is sequential.
- [x] Durable workflow runs/step runs in PostgreSQL with status and execution history.
- [ ] Thực thi step theo dependency; parallelize các step độc lập có giới hạn.
- [~] Worker retries/recovery and bounded step execution exist; per-step retry policy and cancellation are missing.
- [ ] Manual trigger và schedule trigger.
- [ ] GitHub push trigger có signature verification/idempotency; chỉ bật sau khi GitHub integration tuần 4 hoàn tất.
- [ ] MVP steps: deploy, health check, service/container restart, backup/verify, notification, delay/condition.
- [~] API for creating/running workflows and viewing run results; dashboard and cancellation are not implemented.

## Tuần 8 — Security & Hardening

**Trạng thái tuần: `[~]` JWT/RBAC/mTLS/allowlist/audit foundation có sẵn; team identity, audit coverage và security acceptance còn thiếu.**

- [ ] Google OAuth/OIDC với domain restrictions phù hợp cho môi trường nội bộ.
- [ ] TOTP 2FA: setup/verify, recovery, enforcement và test.
- [ ] Refresh-token rotation, logout, session revocation và password reset.
- [ ] Team member list/invitation, role assignment và permission checks.
- [ ] Audit trail đầy đủ cho các hành động thay đổi; audit read API/UI, không lưu token/password/private key/secret values.
- [ ] Firewall mutations chỉ sau read-only inventory: validate, ngăn khóa SSH, timeout/rollback, confirmation và audit.
- [ ] Security tests: RBAC, mTLS/revocation, webhook signature/replay, tenant isolation, secret redaction, SSRF và artifact/Compose isolation.
- [~] Installer integrity checks, signing support, certificate renewal/re-enrollment and operator revocation workflows are implemented; validate recovery on supported managed Linux hosts.
- [~] Restricted Compose đã có internal network, giới hạn container, non-root user và encrypted environment-secret delivery; image digest pinning, health-check overrides và host-level Docker image-store quota chưa có.
- [ ] E2E lifecycle từ server registration đến operation/deployment/monitor/backup/restore/audit.
- [ ] Failure/load tests cho Agent disconnect, Worker crash, retry/lease expiry, metrics/log ingestion và restore.
- [ ] Viết runbooks, xác minh clean install/upgrade/rollback và phát hành internal MVP.

## Thứ tự tiếp tục cho Agent

Hoàn thành từng mục và cập nhật checkbox/status sau khi test thực tế; không nhảy sang deployment trước khi kết thúc phần còn lại của tuần 3.

1. [~] **Agent installer** — script/release pipeline, checksum and optional signature, one-time registration, systemd service; test installation and upgrade on real Linux `amd64`/`arm64` hosts.
2. [x] **Listening ports** — Agent collector/allowlisted job → migration/cache → tenant-scoped API → Dashboard → OpenAPI/unit/integration/E2E. Verified with migration 010, Go tests, PostgreSQL integration, five browser E2E tests and production build.
3. [x] **Firewall read-only và server detail tabs** — UFW/firewalld adapter → bounded inventory → tenant-scoped API/UI → RBAC/audit → Agent disconnect, snapshot boundary, permission và E2E tests. Firewall mutation vẫn chưa được triển khai.
4. [x] **Application/Environment foundation và job reliability** — data/API/RBAC/outbox/Worker dispatch; PostgreSQL integration test cho retry/idempotency/lease behavior.
5. [x] **Safe Docker image deployment MVP** — Docker Hub image qua Agent, health check, state transitions và rollback khi lỗi; không chạy arbitrary shell. Bổ sung kiểm thử trên Agent/host Docker thật trước khi phát hành.
6. [x] **Restricted Compose deployment** — allowlisted prebuilt-image subset, Docker API only, resource/network/disk/time bounds, secrets qua encrypted environment delivery; Docker Engine integration trên host Linux thực tế vẫn cần xác minh.
7. [x] **ZIP artifact upload** — validation có giới hạn, private object storage, tenant-scoped metadata, idempotency, quota và delete. Thêm build/deploy từ artifact sau khi sandbox có security acceptance; chưa có malware scanning hoặc retention tự động.
8. [~] **GitHub App/webhooks** — installation/repository ownership and signed, replay-safe push receipt are implemented. Push deployment remains blocked until source build sandbox acceptance. **Domain/HTTPS** stays pending until the proxy-to-Agent hosting topology and domain-verification flow are defined.
9. **Monitoring/Logging/Incidents**, theo thứ tự monitors → history/uptime → Loki ingestion/search → incident/notification/status page.
10. **Backup/Restore**, sau khi object storage và durable job execution sẵn sàng; bao gồm test restore.
11. **Workflow engine**, chỉ dùng các action đã triển khai ở các tuần trước.
12. **Security, failure/load/E2E acceptance, documentation và internal release**.

### Definition of Done cho mỗi vertical slice

- Có migration up/down nếu thay đổi schema.
- Có API validation, tenant scoping, RBAC và error behavior rõ ràng.
- Có OpenAPI update và Dashboard tương ứng khi feature có UI.
- Có unit tests; thêm PostgreSQL/integration/E2E tests cho đường đi mới.
- Job/Agent output có timeout và size limit; không chấp nhận arbitrary commands hoặc success-shaped fallback.
- Có audit/redaction khi thao tác thay đổi trạng thái hoặc xử lý dữ liệu nhạy cảm.
- Chạy test/build liên quan và ghi kết quả vào roadmap.

## Lệnh kiểm thử hiện tại

```powershell
go test ./...
docker compose --profile test run --build --rm api-integration-test
Push-Location apps/dashboard
npm test
npm run build
Pop-Location
```

Trạng thái gần nhất: migrations 014–016 đã được áp dụng; `go test ./...` and PostgreSQL API/Worker integration tests pass. Compose health checks pass for API, Worker, PostgreSQL, Redis, MinIO, Dashboard, Caddy and Loki; a real `pg_dump` upload to MinIO completed with checksum verification. Installer passes ShellCheck/Bash syntax validation; release workflow passes actionlint; Agent builds for Linux amd64/arm64. Docker Engine mock tests cover loopback binding, container restrictions, retry reuse and rollback. Dashboard unit/E2E tests and production build passed previously; installer installation on a real managed Linux host and deployment on a real Agent/host Docker remain unverified.

## Ngoài phạm vi MVP ban đầu

- SAML SSO, SCIM và custom role builder nâng cao.
- PR Preview tự động hoàn chỉnh với cleanup/TTL đa môi trường.
- Blue-green/canary deployment.
- Advanced network monitoring/anomaly detection.
- Cross-region disaster recovery.

