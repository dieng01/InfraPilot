# InfraPilot

InfraPilot is a Go-first, self-hosted infrastructure control plane. This repository implements the **Foundation Repository (Deliverable 1)**, **Go Agent MVP (Deliverable 2)**, **Server Management MVP (Deliverable 3)**, core **Application Deployment (Deliverable 4)**, and the **Monitoring & Logging MVP (Week 5)**. It includes rotating refresh tokens, revocable sessions, SMTP password reset, scheduled control-plane PostgreSQL backups, a constrained workflow API/Worker, GitHub App repository connection and webhook intake, DNS-verified domain routing, centralized log search, incidents, notifications, and public status pages.

Some capabilities remain deliberately limited: ZIP artifacts are validated and stored but are not built or executed; GitHub push deliveries are recorded but do not deploy source until an isolated build sandbox is accepted; scheduled backups cover only the InfraPilot control-plane database and have no restore flow; workflows are sequential and do not yet have a Dashboard. See the [Vietnamese Guides](./docs/guides/README.md) and [Roadmap](./docs/ROADMAP.md) for setup steps and current boundaries.

## Included

- Next.js dashboard
- Go modular-monolith API
- Go worker with durable PostgreSQL job execution, retries/recovery, and Redis queue wake-ups
- PostgreSQL migrations
- Redis, MinIO, Loki and Caddy infrastructure
- Short-lived JWT access tokens, rotating refresh tokens, session revocation and password reset
- Organization-scoped RBAC permissions and audit logging
- PostgreSQL transactional outbox foundation
- OpenAPI 3.1 specification
- Docker Compose deployment
- Go Agent registration, mTLS identity, heartbeat and metrics ingestion
- Allowlisted systemd and Docker container job execution
- Server management dashboard with resource charts, service/container controls, process/port/firewall inventory, network counters, container logs, server settings and job history
- Tenant-scoped application/environment management and Docker Hub image deployment through a registered Agent
- Restricted Compose deployments and validated private ZIP source artifacts in S3-compatible storage
- Scheduled control-plane PostgreSQL backups to S3-compatible storage, with checksum verification and 7-day default retention
- Tenant-scoped sequential workflow definitions with a limited allowlisted step registry (no arbitrary shell execution)
- Compose health checks, bounded container resources and 7-day Loki retention

## Start

Copy environment defaults (development credentials only; replace them before any non-local deployment):

```powershell
Copy-Item .env.example .env
docker compose up --build
```

Open:

- Dashboard: http://localhost
- API health: http://localhost/api/v1/health
- OpenAPI: http://localhost/openapi.yaml

Create an account through `POST /api/v1/auth/register`, for example:

```powershell
curl.exe -X POST http://localhost/api/v1/auth/register `
  -H "Content-Type: application/json" `
  -d '{\"organization\":\"Internal Infrastructure\",\"email\":\"admin@example.internal\",\"password\":\"change-me-now\",\"name\":\"Admin\"}'
```

Password reset requires SMTP STARTTLS configuration (`SMTP_HOST`, `SMTP_FROM`, and optionally matching `SMTP_USERNAME`/`SMTP_PASSWORD`). Set `PUBLIC_APP_URL` to the dashboard's public URL. Set `COOKIE_SECURE=true` when serving the dashboard over HTTPS.

To configure deployment environment variables, set `DEPLOYMENT_ENCRYPTION_KEY` to a base64-encoded, cryptographically random 32-byte key in `.env` before saving any values (generate one with PowerShell: `$bytes = New-Object byte[] 32; $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose(); [Convert]::ToBase64String($bytes)`). Keep it stable and backed up separately from the database; losing it makes stored values unrecoverable. The API encrypts values at rest, returns only variable names to the dashboard, and includes plaintext only in the matching Agent deployment job over mTLS. The API caps values at 128 variables, 16 KiB each, and 32 KiB total. Values are not written to deployment logs or job records. A host administrator with access to Docker can still inspect a running container's environment. Key rotation is not yet supported.

The Worker creates a daily PostgreSQL custom-format dump in the configured S3-compatible bucket (`S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_BUCKET`). ZIP artifacts are stored privately in `S3_ARTIFACTS_BUCKET` (defaults to `infrapilot-artifacts`); the API service requires access to the same S3 endpoint and credentials. `BACKUP_RETENTION_DAYS` defaults to 7. These backups cover the InfraPilot control-plane database only; they do not include managed-server files, volumes, or application data, and this MVP does not provide restore orchestration. Workflow definitions are sequential and limited to the documented allowlisted step types; arbitrary commands are not supported.

Login:

```powershell
curl.exe -X POST http://localhost/api/v1/auth/login `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"admin@example.internal\",\"password\":\"change-me-now\"}'
```

## Local Go checks

```powershell
go mod tidy
go test ./...
go build ./agent/cmd/agent ./apps/api ./apps/worker
```

## Test suites

Run Go unit tests with `go test ./...`. PostgreSQL-backed API and Worker integration tests use isolated fixtures and clean them up after the run:

```powershell
docker compose --profile test run --build --rm api-integration-test
```

Dashboard unit tests and browser end-to-end flows use Playwright. Install Chromium once after installing the dashboard packages:

```powershell
Push-Location apps/dashboard
npm ci
npx playwright install chromium
npm test
Pop-Location
```

The browser tests use a deterministic mocked API; the integration suite exercises the real API handlers and PostgreSQL schema.

## Go Agent (Deliverable 2)

The control plane listens for Agents on TLS port `8443`. Set `AGENT_SERVER_NAMES` to the hostname that Agents will use and `AGENT_PUBLIC_URL` before starting the API. The generated server certificate uses those names; its CA key persists in the `agent_ca_data` volume.

Create a one-time registration token as an authenticated Owner/Admin:

```powershell
$token = Invoke-RestMethod -Method Post `
  -Uri http://localhost/api/v1/servers/registration-tokens `
  -Headers @{ Authorization = "Bearer $accessToken" } `
  -ContentType application/json `
  -Body '{"server_name":"production-vps-01"}'

$token.registration_token
$token.ca_certificate_pem | Set-Content -NoNewline -Encoding ascii control-plane-ca.crt
```

The token expires after 15 minutes and is accepted once. Copy the CA certificate and the installer script to the managed host over a trusted channel. On the managed Linux host, run the installer as root:

```bash
sudo bash scripts/install-agent.sh \
  --version v0.1.0 \
  --server-url https://control-plane.example.internal:8443 \
  --server-name production-vps-01 \
  --server-ca-file ./control-plane-ca.crt
```

The installer supports Linux `amd64` and `arm64` with systemd. It downloads the versioned release binary, verifies its SHA-256 against `SHA256SUMS`, optionally verifies the manifest signature when `--signature-public-key` is supplied, performs one-time registration, and enables `infrapilot-agent.service`. Configure the Actions secret `AGENT_RELEASE_SIGNING_PRIVATE_KEY` and pass its matching public key to require signature verification; checksum-only installs trust the release over HTTPS. Release assets are built by [release-agent.yml](./.github/workflows/release-agent.yml) when a `v*` tag is pushed.

Publish a new `v*` release built from this source before installing or upgrading managed hosts; older Agent binaries do not include the privileged-helper mode required by the updated systemd units.

To enable signed releases, generate an RSA key pair on a trusted workstation, store only the private PEM as the `AGENT_RELEASE_SIGNING_PRIVATE_KEY` Actions secret, and distribute the public PEM through a trusted channel:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out agent-release-signing-private.pem
openssl pkey -in agent-release-signing-private.pem -pubout -out agent-release-signing-public.pem
```

Never commit the private key. Use `--signature-public-key agent-release-signing-public.pem` when installing to require the detached signature.

The installer prompts for the one-time token without echoing it. For automated provisioning, provide it through `INFRAPILOT_REGISTRATION_TOKEN`; the token is not written to the Agent config or systemd unit. Existing certificate identities are reused on reinstall, and a mismatched CA is rejected.

The Agent service runs as the dedicated `infrapilot` account and cannot access the Docker socket or modify its installation/configuration. Operations requiring host privileges are sent over `/run/infrapilot/privileged.sock` to the systemd-activated root helper. The socket is accessible only to the dedicated `infrapilot` group, and the helper accepts only registered systemd, Docker, process/port, and firewall-inventory operations. The helper uses fixed command arguments and does not provide a shell or arbitrary command interface. Do not expose the Docker socket to the Control Plane.

On first registration, the Agent creates its own private key, submits a CSR over TLS, and stores the issued client certificate and key with restrictive permissions. It then uses mTLS for heartbeat, metrics, polling and job results.

Agent operational logs are redacted before they are written or buffered, then sent to Loki over the mTLS-only `/api/v1/agent/v1/logs/batch` endpoint. The in-memory queue is capped at 500 entries; batches contain at most 50 entries/128 KiB, individual messages are capped at 4 KiB, and the API independently enforces a 100-entry/256 KiB request limit and repeats redaction before forwarding. Queue overflow and delivery failures are reported through the Agent logger; stale records are discarded rather than retried indefinitely. The batch transport currently carries Agent-generated logs, not system journal or arbitrary container logs.

Agent certificates renew automatically starting 30 days before expiration. Each renewal creates a new key and certificate; the Agent persists them in an atomically replaced, permission-restricted credential bundle before switching new TLS connections to the rotated identity. Older generations are retired when the new certificate first authenticates. Operators with `server.read` can inspect credential metadata at `GET /api/v1/servers/{id}/credentials`; `server.update` is required to revoke one credential (`POST /api/v1/servers/{id}/credentials/{credentialId}/revoke`), revoke all credentials (`POST /api/v1/servers/{id}/credentials/revoke-all`), or issue a one-time re-enrollment token (`POST /api/v1/servers/{id}/credentials/re-enrollment-token`). Re-enrollment tokens expire after 15 minutes, are stored hashed, and are bound to the existing server ID.

To re-enroll a host, issue a token for that server and run the installer with `--re-enroll`; it prompts for the token without echoing it and reuses the existing CA and server identity:

```bash
sudo bash scripts/install-agent.sh \
  --version v0.1.0 \
  --server-url https://control-plane.example.internal:8443 \
  --server-name production-vps-01 \
  --server-ca-file /etc/infrapilot/control-plane-ca.crt \
  --re-enroll
```

Re-enrollment requires an existing Agent identity and a current Control Plane CA. If a certificate is explicitly revoked, issue a re-enrollment token through the authenticated API before running the installer.

Only registered operations are executable: `system.service.{list,status,start,stop,restart,enable,disable}`, `system.process.list`, `system.port.list`, `system.firewall.list`, `docker.container.{list,inspect,start,stop,restart}`, `docker.image.list`, and `docker.image.deploy`. Firewall collection is read-only and uses fixed UFW/firewalld commands; it never changes firewall rules. Job results are explicitly marked failed when an operation cannot run. Certificate revocation is enforced by the credential status stored in PostgreSQL.

## Server Management UI (Deliverable 3)

After signing in, use the dashboard to view the organization-scoped server list and open a server detail page. The detail page shows recent CPU, memory and disk metrics, cached service/process/port/firewall/container inventories, cumulative network byte counters, bounded Docker container logs, server display-name settings, allowlisted service and container actions, and that server's job execution history. Process snapshots are read-only and capped at 500 entries; listening-port snapshots include TCP listeners and bound UDP ports and are capped at 1,000 entries; firewall snapshots report at most 200 rules per provider. Firewall inventory supports read-only UFW/firewalld status and rules on Linux. Network values are cumulative counters, not rates or per-interface readings. Container Logs is limited to the Agent's recent Docker logs (up to 200 lines/64 KiB), not centralized logging. Metrics refresh every 15 seconds while the Metrics tab is open.

Service and container inventory is refreshed on demand through the Agent. Successful container inventory is persisted by the API so it remains visible between refreshes. Job history and inventory endpoints require the corresponding `server.read` or `job.read` permission; service/container operations are additionally checked against their existing RBAC permissions.

## Application Deployment (Deliverable 4 MVP)

The dashboard supports creating applications and environments, configuring encrypted environment variables, deploying a Docker Hub image to an online Agent, and viewing deployment status, history and bounded deployment logs. A prior successful version can be rolled back by creating a new deployment from its stored Docker Hub image reference; use immutable image tags/digests to avoid tag drift. Rollback requires the `deployment.rollback` permission. The API scopes records to the caller's organization and requires deployment permissions. Deployment requests accept an optional `Idempotency-Key`; retries with the same key and payload return the original deployment, including concurrent requests.

The Agent pulls and runs the image without arbitrary shell execution. Published host ports bind to `127.0.0.1`; containers drop Linux capabilities and enable `no-new-privileges`. Images with a Docker health check must become healthy; images without one are reported as `running_unchecked`. A failed deployment attempts to restart the preceding managed container. Environment variable values are passed only to their selected deployment and are redacted from Agent deployment errors.

This is a limited MVP: only public Docker Hub images are supported. Restricted Compose submissions accept at most eight services using prebuilt Docker Hub images; the Agent validates the subset and creates containers through the Docker API rather than invoking the Compose CLI. Builds, commands/entrypoints, volumes, host networking, privileged mode, inline environment values, UDP and non-loopback port bindings are rejected. Services share an internal network; each container runs as UID 65532 with a read-only root filesystem, 512 MiB memory, one CPU, 128 PIDs, a 64 MiB `/tmp`, and a 1 GiB Docker storage quota. Image pulls are limited to 1 GiB per image and 2 GiB per deployment, and execution times out after two minutes. Deployment fails if the Docker daemon cannot enforce the storage quota. The shared Docker image cache still needs host-level capacity/cleanup policy, and containers share the host kernel; this is not a VM-grade sandbox for hostile code.

ZIP uploads are limited to 50 MiB compressed, 250 MiB expanded, 10,000 entries, 64 MiB per file and 100 artifacts/1 GiB per application; at most four uploads are processed concurrently and the API read timeout is two minutes. The API requires a `.zip` filename and ZIP structure, validates the central directory and CRCs, rejects path traversal, duplicate paths, special files, encrypted entries and high compression ratios, and records a SHA-256 checksum. Objects are private in S3-compatible storage and can be listed/deleted only within their organization/application scope. Validation does not scan for malware or execute/extract the source.

GitHub App installation and repository connection are supported when `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY_FILE` and a 32-byte `GITHUB_APP_WEBHOOK_SECRET` are configured. Mount the RSA private key into the API container read-only with owner-only permissions. Configure the GitHub App Setup URL as `https://<control-plane>/api/v1/github/setup`, its Webhook URL as `https://<control-plane>/api/v1/webhooks/github`, and subscribe to `push`, `installation`, and `installation_repositories`. Installation state is single-use and expires after ten minutes; installation/repository access tokens are short-lived and never stored. Webhooks verify HMAC-SHA256 over the bounded raw body and deduplicate by GitHub delivery ID and repository/branch/commit. Matching pushes are durably recorded as `blocked_sandbox`: they do not execute or deploy repository source until the isolated build sandbox, quotas, TTL and cleanup tests are accepted. Pull-request preview remains disabled.

Custom domains require an eligible successful image deployment with a published loopback host port; restricted Compose deployments are not eligible because they do not yet define a safe public target service. Mapped environments must keep that host port unchanged across image deployments and rollbacks; this is enforced before replacement. Add the domain through the application API/dashboard, then publish the returned TXT record at `_infrapilot-challenge.<domain>` and verify it. Only a matching DNS proof queues the managed-host Agent to add a Caddy route to `127.0.0.1:<host_port>`. Provision Caddy on each managed host with Admin API bound exclusively to `127.0.0.1:2019` and an HTTP server named `srv0` listening on ports 80 and 443; never expose the Caddy Admin API publicly. Caddy requires public DNS to point to the host and inbound ports 80/443 for automatic HTTPS issuance. Route changes fail closed if Caddy is unavailable or not configured. See [ROADMAP.md](./docs/ROADMAP.md) for limitations and remaining work.

Example per-host Caddy JSON config (keep Caddy's data directory persistent for certificate storage):

```json
{
  "admin": { "listen": "127.0.0.1:2019" },
  "apps": {
    "http": {
      "servers": {
        "srv0": { "listen": [":80", ":443"], "routes": [] }
      }
    }
  }
}
```

Run Caddy with this config as a managed service. InfraPilot inserts verified host-matched routes at the start of `srv0` and never replaces an existing route ID with different configuration.

## Monitoring & Logging (Week 5 MVP)

The Monitoring workspace supports HTTP/HTTPS, TCP and DNS monitors with 60- to 3,600-second intervals, 1- to 30-second timeouts, retries, expected HTTP/DNS values, failure thresholds and bounded check history. HTTP/TCP targets must resolve exclusively to public IP addresses; private, loopback, link-local, metadata and reserved ranges are rejected both when configured and immediately before each connection. Redirects are not followed. Each organization can have up to 100 enabled monitors. Monitor history is retained for 30 days.

The Agent sends redacted, bounded operational logs plus recent `infrapilot-agent.service` journald entries and bounded logs from managed Docker containers to Loki over its authenticated transport. Search is organization-scoped and limited to 500 results and a 24-hour time range, with server, application, environment, deployment, source, level and keyword filters. Container logs are associated with a deployment only when the container ID maps to a successful deployment on that server.

Monitor failures open incidents after the configured threshold; recovery resolves them automatically. Incidents support acknowledgement, organization-member assignment, notes and timeline history. Maintenance windows can suppress alerts organization-wide or for selected monitors. HTTPS webhook, Slack and Teams channels are stored encrypted and sent by the Worker with bounded retries; set the same `DEPLOYMENT_ENCRYPTION_KEY` for API and Worker to manage channels. Outbound notification requests pin validated public DNS addresses, require HTTPS on port 443 and do not follow redirects. Published status pages expose only configured component names, health and 24-hour uptime and need no account or subscription.

## Structure

- `apps/api` - REST API
- `apps/worker` - asynchronous worker
- `apps/dashboard` - Next.js dashboard
- `internal/auth` - JWT implementation
- `internal/platform` - database and Redis platform adapters
- `agent/privilege` - bounded Unix-socket RPC between the unprivileged Agent and root helper
- `migrations` - PostgreSQL migrations
- `deployments` - Docker and Caddy configuration
- `docs/openapi` - OpenAPI 3.1 specification
