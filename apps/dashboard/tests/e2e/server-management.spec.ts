import { expect, Page, test } from "@playwright/test";

const serverID = "7cc501ee-c7a9-4ad0-9388-3ee3f7130b6d";

type MockJob = {
  id: string;
  type: string;
  status: string;
  error: string;
  result: unknown;
  created_at: string;
  updated_at: string;
};

async function openDashboard(page: Page) {
  const calls: string[] = [];
  const now = new Date().toISOString();
  const metrics = [{
    cpu_usage: 12.5,
    memory_used: 104857600,
    memory_total: 1073741824,
    disk_used: 1073741824,
    disk_total: 10737418240,
    network_rx: 1024,
    network_tx: 2048,
    collected_at: new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString(),
  }, {
    cpu_usage: 35.4,
    memory_used: 536870912,
    memory_total: 1073741824,
    disk_used: 3221225472,
    disk_total: 10737418240,
    network_rx: 2048,
    network_tx: 4096,
    collected_at: now,
  }];
  const services = [{
    service_name: "ssh.service",
    service_status: "active/running",
    enabled: true,
    updated_at: now,
  }, {
    service_name: "nginx.service",
    service_status: "failed/failed",
    enabled: false,
    updated_at: now,
  }];
  const processes = [{ pid: 1, name: "systemd", status: "S" }];
  const listeningPorts = [
    { protocol: "tcp", address: "0.0.0.0", port: 22, pid: 1 },
    { protocol: "udp", address: "::", port: 53, pid: 2 },
  ];
  let serverName = "edge-server";
  let serverStatus = "online";
  let firewall: {
    status: string;
    providers: { name: string; status: string; rules: { detail: string }[]; truncated: boolean }[];
    truncated: boolean;
    collected_at: string;
  } = {
    status: "unavailable",
    providers: [],
    truncated: false,
    collected_at: now,
  };
  let containers = [{
    container_id: "container-123",
    names: ["/api"],
    image: "nginx:stable",
    state: "running",
    status: "Up 10 minutes",
  }];
  const jobs: MockJob[] = [];
  const applications: { id: string; name: string; app_type: string; created_at: string }[] = [];
  const environments: { id: string; name: string; environment_type: string; server_id: string; server_name: string }[] = [];
  const deployments: {
    id: string; environment_id: string; environment_name: string; deployment_type: string; image: string;
    container_port: number; host_port: number | null; status: string; container_id: string | null;
    error: string | null; created_at: string;
  }[] = [];
  const domains: {
    id: string; domain: string; challenge_name: string; challenge_value: string; status: string;
    environment_id: string; deployment_id: string; server_id: string; error: string | null;
  }[] = [];
  const artifacts: {
    id: string; filename: string; content_type: string; size_bytes: number;
    expanded_size_bytes: number; file_count: number; checksum_sha256: string; created_at: string;
  }[] = [];
  const githubInstallations = [{
    installation_id: 501,
    account_login: "infrapilot-test",
    account_type: "Organization",
    status: "active",
  }];
  const githubRepositories = [{
    id: 7001,
    full_name: "infrapilot-test/payments",
    default_branch: "main",
    private: true,
  }];
  let githubConnection: {
    installation_id: number; repository_id: number; repository: string;
    branch: string; environment_id: string; created_at: string;
  } | null = null;
  let nextJobID = 1;

  await page.addInitScript(() => {
    window.localStorage.setItem("infrapilot_token", "e2e-test-token");
  });
  await page.route("**/api/v1/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace("/api/v1", "");
    const method = request.method();
    calls.push(`${method} ${path}${url.search}`);

    if (path === "/health") {
      await route.fulfill({ status: 200, json: { status: "healthy" } });
      return;
    }
    if (path === "/servers" && method === "GET") {
      await route.fulfill({
        status: 200,
        json: { data: [{ id: serverID, name: serverName, hostname: "edge-01", os: "Ubuntu 24.04", status: serverStatus, last_seen_at: now }] },
      });
      return;
    }
    if (path === `/servers/${serverID}` && method === "GET") {
      await route.fulfill({
        status: 200,
        json: {
          id: serverID,
          name: serverName,
          hostname: "edge-01",
          status: serverStatus,
          os: { name: "Ubuntu", version: "24.04", architecture: "amd64" },
          agent_version: "test-agent",
          last_seen_at: now,
        },
      });
      return;
    }
    if (path === `/servers/${serverID}` && method === "PUT") {
      const body = request.postDataJSON() as { name: string };
      serverName = body.name;
      await route.fulfill({ status: 200, json: { id: serverID, name: serverName } });
      return;
    }
    if (path === "/servers/registration-tokens" && method === "POST") {
      const body = request.postDataJSON() as { server_name: string };
      await route.fulfill({
        status: 201,
        json: {
          registration_token: "one-time-registration-token",
          server_name: body.server_name,
          expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
          agent_server_url: "https://localhost:8443",
          ca_certificate_pem: "-----BEGIN CERTIFICATE-----\ntest-ca\n-----END CERTIFICATE-----\n",
        },
      });
      return;
    }
    if (path === `/servers/${serverID}/metrics`) {
      await route.fulfill({ status: 200, json: { data: metrics } });
      return;
    }
    if (path === `/servers/${serverID}/services/inventory`) {
      await route.fulfill({ status: 200, json: { data: services } });
      return;
    }
    if (path === `/servers/${serverID}/containers/inventory`) {
      await route.fulfill({ status: 200, json: { data: containers } });
      return;
    }
    if (path === `/servers/${serverID}/processes/inventory`) {
      await route.fulfill({ status: 200, json: { data: processes, truncated: false, collected_at: now } });
      return;
    }
    if (path === `/servers/${serverID}/ports/inventory`) {
      await route.fulfill({ status: 200, json: { data: listeningPorts, truncated: false, collected_at: now } });
      return;
    }
    if (path === `/servers/${serverID}/firewall/inventory`) {
      await route.fulfill({ status: 200, json: firewall });
      return;
    }
    if (path === "/jobs") {
      await route.fulfill({ status: 200, json: { data: jobs } });
      return;
    }
    if (path === "/applications" && method === "GET") {
      await route.fulfill({ status: 200, json: { data: applications } });
      return;
    }
    if (path === "/github/installations" && method === "GET") {
      await route.fulfill({ status: 200, json: { data: githubInstallations } });
      return;
    }
    if (path === "/github/installations" && method === "POST") {
      await route.fulfill({ status: 200, json: { url: "https://github.com/apps/infrapilot/installations/new?state=test" } });
      return;
    }
    if (path === "/github/installations/501/repositories" && method === "GET") {
      await route.fulfill({ status: 200, json: { data: githubRepositories } });
      return;
    }
    if (path === "/applications" && method === "POST") {
      const body = request.postDataJSON() as { name: string };
      const application = { id: "application-1", name: body.name, app_type: "docker", created_at: now };
      applications.unshift(application);
      await route.fulfill({ status: 201, json: application });
      return;
    }
    const applicationEnvironments = path.match(/^\/applications\/([^/]+)\/environments$/);
    if (applicationEnvironments && method === "GET") {
      await route.fulfill({ status: 200, json: { data: environments } });
      return;
    }
    if (applicationEnvironments && method === "POST") {
      const body = request.postDataJSON() as { name: string; environment_type: string; server_id: string };
      const environment = { id: "environment-1", ...body, server_name: serverName };
      environments.unshift(environment);
      await route.fulfill({ status: 201, json: environment });
      return;
    }
    if (/^\/applications\/[^/]+\/environments\/[^/]+\/variables$/.test(path) && method === "GET") {
      await route.fulfill({ status: 200, json: { data: [] } });
      return;
    }
    const applicationGitHub = path.match(/^\/applications\/([^/]+)\/github$/);
    if (applicationGitHub && method === "GET") {
      await route.fulfill({ status: 200, json: { data: githubConnection } });
      return;
    }
    if (applicationGitHub && method === "POST") {
      const body = request.postDataJSON() as {
        installation_id: number; repository_id: number; branch: string; environment_id: string;
      };
      githubConnection = {
        ...body,
        repository: "infrapilot-test/payments",
        created_at: now,
      };
      await route.fulfill({ status: 200, json: { data: githubConnection } });
      return;
    }
    if (applicationGitHub && method === "DELETE") {
      githubConnection = null;
      await route.fulfill({ status: 204 });
      return;
    }
    const applicationDomains = path.match(/^\/applications\/([^/]+)\/domains$/);
    if (applicationDomains && method === "GET") {
      await route.fulfill({ status: 200, json: { data: domains } });
      return;
    }
    if (applicationDomains && method === "POST") {
      const body = request.postDataJSON() as { domain: string; deployment_id: string };
      const domain = {
        id: "domain-1", domain: body.domain, challenge_name: `_infrapilot-challenge.${body.domain}`,
        challenge_value: "opaque-dns-challenge", status: "pending_dns", environment_id: "environment-1",
        deployment_id: body.deployment_id, server_id: serverID, error: null,
      };
      domains.unshift(domain);
      await route.fulfill({ status: 201, json: domain });
      return;
    }
    const applicationDomain = path.match(/^\/applications\/([^/]+)\/domains\/([^/]+)(?:\/(verify))?$/);
    if (applicationDomain && applicationDomain[3] === "verify" && method === "POST") {
      const domain = domains.find(item => item.id === applicationDomain[2]);
      if (domain) domain.status = "provisioning";
      await route.fulfill({ status: 202, json: { id: applicationDomain[2], status: "provisioning" } });
      return;
    }
    if (applicationDomain && !applicationDomain[3] && method === "DELETE") {
      const index = domains.findIndex(item => item.id === applicationDomain[2]);
      if (index >= 0) domains.splice(index, 1);
      await route.fulfill({ status: 204 });
      return;
    }
    const applicationArtifacts = path.match(/^\/applications\/([^/]+)\/artifacts$/);
    if (applicationArtifacts && method === "GET") {
      await route.fulfill({ status: 200, json: { data: artifacts } });
      return;
    }
    if (applicationArtifacts && method === "POST") {
      if (!request.headers()["content-type"]?.startsWith("multipart/form-data;")) {
        await route.fulfill({ status: 400, json: { error: "Expected multipart upload" } });
        return;
      }
      const artifact = {
        id: "artifact-1", filename: "source.zip", content_type: "application/zip",
        size_bytes: 1024, expanded_size_bytes: 2048, file_count: 2,
        checksum_sha256: "a".repeat(64), created_at: now,
      };
      artifacts.unshift(artifact);
      await route.fulfill({ status: 201, json: { id: artifact.id, status: "stored" } });
      return;
    }
    const applicationArtifact = path.match(/^\/applications\/([^/]+)\/artifacts\/([^/]+)$/);
    if (applicationArtifact && method === "DELETE") {
      const index = artifacts.findIndex(item => item.id === applicationArtifact[2]);
      if (index >= 0) artifacts.splice(index, 1);
      await route.fulfill({ status: 204 });
      return;
    }
    const applicationDeployments = path.match(/^\/applications\/([^/]+)\/deployments$/);
    if (applicationDeployments && method === "GET") {
      await route.fulfill({ status: 200, json: { data: deployments } });
      return;
    }
    if (applicationDeployments && method === "POST") {
      const body = request.postDataJSON() as { environment_id: string; image: string; container_port: number; host_port: number };
      const deployment = {
        id: "deployment-1", ...body, deployment_type: "image", environment_name: "production",
        host_port: body.host_port || 8080, status: "succeeded", container_id: "container-123", error: null, created_at: now,
      };
      deployments.unshift(deployment);
      await route.fulfill({ status: 202, json: { id: deployment.id, status: deployment.status } });
      return;
    }
    if (/^\/deployments\/[^/]+\/logs$/.test(path) && method === "GET") {
      await route.fulfill({ status: 200, json: { data: [] } });
      return;
    }
    if (path === `/servers/${serverID}/services` && method === "GET") {
      const id = `service-job-${nextJobID++}`;
      jobs.unshift({ id, type: "system.service.list", status: "succeeded", error: "", result: services, created_at: now, updated_at: now });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/services/restart` && method === "POST") {
      const id = `restart-job-${nextJobID++}`;
      jobs.unshift({ id, type: "system.service.restart", status: "succeeded", error: "", result: { active_state: "active" }, created_at: now, updated_at: now });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/services/ssh.service/logs` && method === "GET") {
      const id = `service-logs-job-${nextJobID++}`;
      jobs.unshift({
        id,
        type: "system.service.logs",
        status: "succeeded",
        error: "",
        result: { service: "ssh.service", logs: "sshd started\nready for connections" },
        created_at: now,
        updated_at: now,
      });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/containers` && method === "GET") {
      const id = `container-job-${nextJobID++}`;
      containers = [...containers, {
        container_id: "container-worker",
        names: ["/worker"],
        image: "worker:latest",
        state: "running",
        status: "Up 1 minute",
      }];
      jobs.unshift({ id, type: "docker.container.list", status: "succeeded", error: "", result: containers, created_at: now, updated_at: now });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/processes` && method === "GET") {
      const id = `process-job-${nextJobID++}`;
      jobs.unshift({ id, type: "system.process.list", status: "succeeded", error: "", result: { processes }, created_at: now, updated_at: now });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/ports` && method === "GET") {
      const id = `ports-job-${nextJobID++}`;
      jobs.unshift({ id, type: "system.port.list", status: "succeeded", error: "", result: { ports: listeningPorts }, created_at: now, updated_at: now });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/firewall` && method === "GET") {
      const id = `firewall-job-${nextJobID++}`;
      firewall = {
        status: "active",
        providers: [{
          name: "ufw",
          status: "active",
          rules: [{ detail: "22/tcp ALLOW IN Anywhere" }],
          truncated: false,
        }],
        truncated: false,
        collected_at: now,
      };
      jobs.unshift({ id, type: "system.firewall.list", status: "succeeded", error: "", result: firewall, created_at: now, updated_at: now });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    if (path === `/servers/${serverID}/containers/container-123/logs` && method === "GET") {
      const id = `logs-job-${nextJobID++}`;
      jobs.unshift({
        id,
        type: "docker.container.logs",
        status: "succeeded",
        error: "",
        result: { container_id: "container-123", logs: "server started\nready for requests" },
        created_at: now,
        updated_at: now,
      });
      await route.fulfill({ status: 202, json: { job_id: id, status: "queued" } });
      return;
    }
    await route.fulfill({ status: 404, json: { error: `Unhandled mock request: ${method} ${path}` } });
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByRole("button", { name: "edge-server", exact: true })).toBeVisible();
  return { calls, setServerStatus: (status: string) => { serverStatus = status; } };
}

async function selectServer(page: Page) {
  await page.getByRole("button", { name: "edge-server", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "edge-server" })).toBeVisible();
}

test("shows server metrics and historical charts", async ({ page }) => {
  await openDashboard(page);
  await selectServer(page);
  await expect(page.getByText("35.4%", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("img", { name: "CPU history" })).toBeVisible();

  await page.getByRole("tab", { name: "Metrics" }).click();
  await expect(page.getByRole("columnheader", { name: "NETWORK RX" })).toBeVisible();
  await expect(page.getByText("512.0 MB / 1.0 GB")).toBeVisible();
  await expect(page.getByText("Showing 2 of 2 samples")).toBeVisible();
});

test("filters metrics by time range and metric type", async ({ page }) => {
  await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Metrics" }).click();
  await page.getByLabel("Metrics time range").selectOption("1h");
  await expect(page.getByText("Showing 1 of 2 samples")).toBeVisible();
  await page.getByLabel("Metric type").selectOption("cpu");
  await expect(page.getByRole("img", { name: "CPU usage history" })).toBeVisible();
  await expect(page.getByRole("img", { name: "Memory used history" })).toHaveCount(0);
  await expect(page.getByRole("columnheader", { name: "CPU" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "MEMORY" })).toHaveCount(0);
  await page.getByLabel("Metric type").selectOption("network");
  await expect(page.getByRole("columnheader", { name: "NETWORK RX" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "CPU" })).toHaveCount(0);

  const today = new Date();
  const todayValue = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}-${String(today.getDate()).padStart(2, "0")}`;
  await page.getByLabel("Metrics time range").selectOption("custom");
  await page.getByLabel("Metrics from date").fill(todayValue);
  await page.getByLabel("Metrics to date").fill(todayValue);
  await expect(page.getByText("Showing 1 of 2 samples")).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "NETWORK RX" })).toBeVisible();
});

test("refreshes and displays an offline server status", async ({ page }) => {
  const { setServerStatus } = await openDashboard(page);
  setServerStatus("offline");
  await page.getByRole("button", { name: "Refresh servers" }).click();
  await expect(page.getByText("offline", { exact: true })).toBeVisible();
  await expect(page.getByText("Offline / pending")).toBeVisible();
});

test("guides the operator through server registration and Agent installation", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await page.getByRole("button", { name: "Add server", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Register a server and install its Agent" })).toBeVisible();
  await page.getByLabel("New server name").fill("worker-01");
  await page.getByRole("button", { name: "Create one-time token" }).click();
  await expect(page.getByRole("heading", { name: "2. Prepare the Linux host" })).toBeVisible();
  expect(calls).toContain("POST /servers/registration-tokens");
  await expect(page.getByText("This endpoint is only reachable from the Control Plane host.")).toBeVisible();

  await page.getByLabel("Agent endpoint").fill("https://control-plane.example.internal:8443");
  await page.getByLabel("Agent version").fill("v1.2.3");
  await expect(page.getByText("This endpoint is only reachable from the Control Plane host.")).toHaveCount(0);
  await expect(page.locator(".server-setup-command pre")).toContainText("raw.githubusercontent.com/infrapilot/infrapilot/v1.2.3/scripts/install-agent.sh");
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download CA certificate" }).click();
  expect((await downloadPromise).suggestedFilename()).toBe("control-plane-ca.crt");

  await page.getByRole("button", { name: "Continue to installation" }).click();
  await expect(page.getByText("one-time-registration-token")).toBeVisible();
  const installCommand = page.locator(".server-setup-command pre");
  await expect(installCommand).toContainText("--server-url 'https://control-plane.example.internal:8443'");
  await expect(installCommand).toContainText("--server-name 'worker-01'");
  await expect(installCommand).not.toContainText("one-time-registration-token");

  await page.getByRole("button", { name: "I ran the installer" }).click();
  await page.getByRole("button", { name: "Check connection" }).click();
  await expect(page.getByText("Waiting for Agent registration")).toBeVisible();
});

test("runs a service operation and presents its job history", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Services" }).click();
  await expect(page.getByText("ssh.service")).toBeVisible();
  await page.getByRole("row", { name: /ssh\.service/ }).getByRole("button", { name: "restart", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("ssh.service: restart completed.");
  expect(calls).toContain(`POST /servers/${serverID}/services/restart?name=ssh.service`);

  await page.getByRole("tab", { name: "Job history" }).click();
  await expect(page.getByText("system.service.restart")).toBeVisible();
  await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
});

test("filters system services by name and status", async ({ page }) => {
  await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Services" }).click();
  await expect(page.getByText("ssh.service")).toBeVisible();
  await page.getByLabel("Filter services by status").selectOption("failed");
  await expect(page.getByText("nginx.service")).toBeVisible();
  await expect(page.getByText("ssh.service")).toHaveCount(0);

  await page.getByLabel("Filter services by status").selectOption("");
  await page.getByLabel("Filter services by name").fill("ssh");
  await expect(page.getByText("ssh.service")).toBeVisible();
  await expect(page.getByText("nginx.service")).toHaveCount(0);
  await page.getByLabel("Filter services by name").fill("missing");
  await expect(page.getByText("No services match the selected filters.")).toBeVisible();
});

test("refreshes and displays container inventory", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Containers" }).click();
  await expect(page.getByText("/api")).toBeVisible();
  await page.getByRole("button", { name: "Refresh inventory" }).click();
  await expect(page.getByRole("status")).toContainText("Container inventory refreshed.");
  await expect(page.getByText("/worker")).toBeVisible();
  expect(calls).toContain(`GET /servers/${serverID}/containers`);
  expect(calls).toContain(`GET /servers/${serverID}/containers/inventory`);
});

test("refreshes and displays read-only process inventory", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Processes" }).click();
  await expect(page.getByText("systemd", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Refresh inventory" }).click();
  await expect(page.getByRole("status")).toContainText("Process inventory refreshed.");
  expect(calls).toContain(`GET /servers/${serverID}/processes`);
  expect(calls).toContain(`GET /servers/${serverID}/processes/inventory`);
});

test("refreshes and displays read-only listening ports", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Ports" }).click();
  await expect(page.getByText("0.0.0.0", { exact: true })).toBeVisible();
  await expect(page.getByText("22", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Refresh inventory" }).click();
  await expect(page.getByRole("status")).toContainText("Listening port inventory refreshed.");
  expect(calls).toContain(`GET /servers/${serverID}/ports`);
  expect(calls).toContain(`GET /servers/${serverID}/ports/inventory`);
});

test("shows cumulative network counters with their semantics", async ({ page }) => {
  await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Network" }).click();
  await expect(page.getByRole("columnheader", { name: "NETWORK RX · CUMULATIVE" })).toBeVisible();
  await expect(page.getByText("Cumulative RX/TX byte counters from Agent metrics; not rates or per-interface data.")).toBeVisible();
});

test("refreshes and displays read-only firewall inventory", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Firewall" }).click();
  await page.getByRole("button", { name: "Refresh inventory" }).click();
  await expect(page.getByRole("status")).toContainText("Firewall inventory refreshed.");
  await expect(page.getByText("22/tcp ALLOW IN Anywhere")).toBeVisible();
  expect(calls).toContain(`GET /servers/${serverID}/firewall`);
  expect(calls).toContain(`GET /servers/${serverID}/firewall/inventory`);
});

test("fetches bounded logs for a selected container", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Logs" }).click();
  await page.getByRole("button", { name: "Fetch logs" }).click();
  await expect(page.getByText("server started\nready for requests")).toBeVisible();
  expect(calls).toContain(`GET /servers/${serverID}/containers/container-123/logs`);
});

test("fetches bounded logs for a selected system service", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Logs" }).click();
  await page.getByLabel("Log source").selectOption("service");
  await page.getByRole("button", { name: "Fetch logs" }).click();
  await expect(page.getByText("sshd started\nready for connections")).toBeVisible();
  expect(calls).toContain(`GET /servers/${serverID}/services/ssh.service/logs`);
});

test("updates the server display name in settings", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await selectServer(page);
  await page.getByRole("tab", { name: "Settings" }).click();
  await page.getByLabel("Server name").fill("edge-renamed");
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "edge-renamed" })).toBeVisible();
  await expect(page.getByRole("status")).toContainText("Server settings saved.");
  expect(calls).toContain(`PUT /servers/${serverID}`);
});

test("creates an application environment and Docker image deployment", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await page.getByRole("button", { name: "Deployments" }).click();
  await expect(page.getByRole("heading", { name: "Step 1 · Choose an application" })).toBeVisible();
  await page.getByLabel("New application name").fill("payments");
  await page.getByRole("button", { name: "Create application" }).click();
  await expect(page.getByRole("heading", { name: "Step 2 · Choose an environment" })).toBeVisible();
  await expect(page.getByText("payments", { exact: true })).toBeVisible();

  await page.getByLabel("Environment name").fill("production");
  await page.getByLabel("Server").selectOption(serverID);
  await page.getByRole("button", { name: "Create environment" }).click();
  await expect(page.getByText("edge-server")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Step 3 · Choose how to deploy" })).toBeVisible();
  await expect(page.getByRole("button", { name: /Docker image/ })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: /Restricted Compose/ }).click();
  await expect(page.getByLabel("Compose YAML")).toBeVisible();
  await page.getByRole("button", { name: /Docker image/ }).click();

  await page.getByText("Optional: source integrations, environment variables and domains").click();
  await page.getByLabel("ZIP source archive").setInputFiles({
    name: "source.zip",
    mimeType: "application/zip",
    buffer: Buffer.from("PK\u0003\u0004test"),
  });
  await page.getByRole("button", { name: "Upload ZIP" }).click();
  await expect(page.getByText("source.zip", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByText("source.zip", { exact: true })).not.toBeVisible();

  await page.getByLabel("Docker Hub image").fill("nginx:stable");
  await page.getByRole("button", { name: "Deploy image" }).click();
  await expect(page.getByText("nginx:stable", { exact: true })).toBeVisible();
  expect(calls).toContain("POST /applications");
  expect(calls).toContain("POST /applications/application-1/environments");
  expect(calls).toContain("POST /applications/application-1/artifacts");
  expect(calls).toContain("DELETE /applications/application-1/artifacts/artifact-1");
  expect(calls).toContain("POST /applications/application-1/deployments");
});

test("connects an installed GitHub repository to an application environment", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await page.getByRole("button", { name: "Deployments" }).click();
  await page.getByLabel("New application name").fill("payments");
  await page.getByRole("button", { name: "Create application" }).click();
  await page.getByLabel("Environment name").fill("production");
  await page.getByLabel("Server").selectOption(serverID);
  await page.getByRole("button", { name: "Create environment" }).click();

  await page.getByText("Optional: source integrations, environment variables and domains").click();
  await page.getByLabel("Installed account").selectOption("501");
  await page.getByLabel("Repository").selectOption("7001");
  await page.getByLabel("Deployment environment").selectOption("environment-1");
  await page.getByRole("button", { name: "Connect repository" }).click();

  await expect(page.locator("strong").filter({ hasText: "infrapilot-test/payments" })).toBeVisible();
  await expect(page.getByText(/Pushes are verified and recorded, but source execution and automatic deployment remain disabled/)).toBeVisible();
  expect(calls).toContain("GET /github/installations");
  expect(calls).toContain("GET /github/installations/501/repositories");
  expect(calls).toContain("POST /applications/application-1/github");
});

test("proves DNS ownership before enabling a custom domain route", async ({ page }) => {
  const { calls } = await openDashboard(page);
  await page.getByRole("button", { name: "Deployments" }).click();
  await page.getByLabel("New application name").fill("payments");
  await page.getByRole("button", { name: "Create application" }).click();
  await page.getByLabel("Environment name").fill("production");
  await page.getByLabel("Server").selectOption(serverID);
  await page.getByRole("button", { name: "Create environment" }).click();
  await page.getByLabel("Docker Hub image").fill("nginx:stable");
  await page.getByRole("button", { name: "Deploy image" }).click();

  await page.getByText("Optional: source integrations, environment variables and domains").click();
  await page.getByLabel("Domain").fill("app.example.com");
  await page.getByLabel("Successful image deployment").selectOption("deployment-1");
  await page.getByRole("button", { name: "Add domain" }).click();
  await expect(page.getByText("pending_dns", { exact: true })).toBeVisible();
  await expect(page.getByText("_infrapilot-challenge.app.example.com", { exact: true })).toBeVisible();
  await expect(page.getByText("infrapilot-domain-verification=opaque-dns-challenge", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Verify DNS" }).click();
  await expect(page.getByText("provisioning", { exact: true })).toBeVisible();
  expect(calls).toContain("POST /applications/application-1/domains");
  expect(calls).toContain("POST /applications/application-1/domains/domain-1/verify");
});
