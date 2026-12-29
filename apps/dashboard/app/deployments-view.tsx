"use client";

import { FormEvent, useCallback, useEffect, useRef, useState } from "react";

const API = process.env.NEXT_PUBLIC_API_URL || "/api/v1";

type Server = { id: string; name: string; status: string };
type Application = { id: string; name: string; app_type: string; created_at: string };
type Environment = { id: string; name: string; environment_type: string; server_id: string | null; server_name: string | null };
type Deployment = {
  id: string;
  environment_id: string;
  environment_name: string;
  deployment_type: string;
  image: string;
  container_port: number;
  host_port: number | null;
  status: string;
  container_id: string | null;
  error: string | null;
  created_at: string;
};
type ApplicationDomain = {
  id: string;
  domain: string;
  challenge_name: string;
  challenge_value: string;
  status: string;
  environment_id: string;
  deployment_id: string;
  server_id: string;
  error: string | null;
};
type ApplicationArtifact = {
  id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  expanded_size_bytes: number;
  file_count: number;
  checksum_sha256: string;
  created_at: string;
};
type GitHubInstallation = { installation_id: number; account_login: string; account_type: string; status: string };
type GitHubRepository = { id: number; full_name: string; default_branch: string; private: boolean };
type GitHubConnection = {
  installation_id: number;
  repository_id: number;
  repository: string;
  branch: string;
  environment_id: string;
  created_at: string;
};
type Log = { id: number; level: string; message: string; created_at: string };
type Envelope<T> = { data: T };

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

async function request<T>(token: string, path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !(typeof FormData !== "undefined" && options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(`${API}${path}`, { ...options, headers });
  const body: unknown = response.status === 204 ? undefined : await response.json();
  if (!response.ok) {
    const message = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string"
      ? body.error
      : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return body as T;
}

export default function DeploymentsView({
  token,
  servers,
  onError,
}: {
  token: string;
  servers: Server[];
  onError: (message: string) => void;
}) {
  const [applications, setApplications] = useState<Application[]>([]);
  const [applicationID, setApplicationID] = useState("");
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [deploymentMethod, setDeploymentMethod] = useState<"image" | "compose">("image");
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [deployments, setDeployments] = useState<Deployment[]>([]);
  const [domains, setDomains] = useState<ApplicationDomain[]>([]);
  const [domainName, setDomainName] = useState("");
  const [domainDeploymentID, setDomainDeploymentID] = useState("");
  const [artifacts, setArtifacts] = useState<ApplicationArtifact[]>([]);
  const [githubInstallations, setGitHubInstallations] = useState<GitHubInstallation[]>([]);
  const [githubRepositories, setGitHubRepositories] = useState<GitHubRepository[]>([]);
  const [githubConnection, setGitHubConnection] = useState<GitHubConnection | null>(null);
  const [githubInstallationID, setGitHubInstallationID] = useState("");
  const [githubRepositoryID, setGitHubRepositoryID] = useState("");
  const [githubBranch, setGitHubBranch] = useState("");
  const [githubEnvironmentID, setGitHubEnvironmentID] = useState("");
  const [applicationName, setApplicationName] = useState("");
  const [environmentName, setEnvironmentName] = useState("");
  const [environmentType, setEnvironmentType] = useState("production");
  const [serverID, setServerID] = useState("");
  const [environmentID, setEnvironmentID] = useState("");
  const [image, setImage] = useState("");
  const [containerPort, setContainerPort] = useState("80");
  const [hostPort, setHostPort] = useState("");
  const [deploymentIdempotencyKey, setDeploymentIdempotencyKey] = useState("");
  const [composeYAML, setComposeYAML] = useState("");
  const [composeIdempotencyKey, setComposeIdempotencyKey] = useState("");
  const [artifactFile, setArtifactFile] = useState<File | null>(null);
  const [artifactIdempotencyKey, setArtifactIdempotencyKey] = useState("");
  const artifactFileInput = useRef<HTMLInputElement>(null);
  const [environmentVariablesJSON, setEnvironmentVariablesJSON] = useState("{}");
  const [configuredVariableNames, setConfiguredVariableNames] = useState<string[]>([]);
  const [rollbackKeys, setRollbackKeys] = useState<Record<string, string>>({});
  const [logs, setLogs] = useState<Log[]>([]);
  const [busy, setBusy] = useState(false);

  const loadApplications = useCallback(async () => {
    const result = await request<Envelope<Application[]>>(token, "/applications");
    const next = result.data || [];
    setApplications(next);
    setApplicationID(current => next.some(item => item.id === current) ? current : next[0]?.id || "");
    setStep(current => current === 1 && next.length > 0 ? 2 : current);
  }, [token]);

  const loadApplicationData = useCallback(async (id: string) => {
    if (!id) {
      setEnvironments([]);
      setDeployments([]);
      setDomains([]);
      setArtifacts([]);
      setGitHubConnection(null);
      setGitHubRepositories([]);
      return;
    }
    const [environmentResult, deploymentResult, artifactResult, domainResult] = await Promise.all([
      request<Envelope<Environment[]>>(token, `/applications/${id}/environments`),
      request<Envelope<Deployment[]>>(token, `/applications/${id}/deployments`),
      request<Envelope<ApplicationArtifact[]>>(token, `/applications/${id}/artifacts`),
      request<Envelope<ApplicationDomain[]>>(token, `/applications/${id}/domains`),
    ]);
    setEnvironments(environmentResult.data || []);
    setDeployments(deploymentResult.data || []);
    setArtifacts(artifactResult.data || []);
    setDomains(domainResult.data || []);
    setDomainDeploymentID(current => (deploymentResult.data || []).some(item => item.id === current)
      ? current
      : (deploymentResult.data || []).find(item => item.status === "succeeded" &&
        item.deployment_type === "image" && item.host_port)?.id || "");
    setEnvironmentID(current => (environmentResult.data || []).some(item => item.id === current)
      ? current
      : environmentResult.data?.[0]?.id || "");
  }, [token]);

  const loadGitHubData = useCallback(async (id: string) => {
    if (!id) return;
    const [installationResult, connectionResult] = await Promise.all([
      request<Envelope<GitHubInstallation[]>>(token, "/github/installations"),
      request<{ data: GitHubConnection | null }>(token, `/applications/${id}/github`),
    ]);
    const installations = installationResult.data || [];
    setGitHubInstallations(installations);
    setGitHubConnection(connectionResult.data || null);
    const activeInstallations = installations.filter(item => item.status === "active");
    const selectedInstallation = connectionResult.data?.installation_id ||
      activeInstallations[0]?.installation_id;
    setGitHubInstallationID(selectedInstallation ? String(selectedInstallation) : "");
    setGitHubRepositoryID(connectionResult.data?.repository_id
      ? String(connectionResult.data.repository_id)
      : "");
    setGitHubBranch(connectionResult.data?.branch || "");
    setGitHubEnvironmentID(connectionResult.data?.environment_id || "");
    if (selectedInstallation) {
      const repositoryResult = await request<Envelope<GitHubRepository[]>>(
        token, `/github/installations/${selectedInstallation}/repositories`,
      );
      setGitHubRepositories(repositoryResult.data || []);
    } else {
      setGitHubRepositories([]);
    }
  }, [token]);

  useEffect(() => {
    let active = true;
    loadApplications().catch(reason => {
      if (active) onError(reason instanceof Error ? reason.message : "Could not load applications");
    });
    return () => { active = false; };
  }, [loadApplications, onError]);

  useEffect(() => {
    let active = true;
    loadApplicationData(applicationID).catch(reason => {
      if (active) onError(reason instanceof Error ? reason.message : "Could not load deployment data");
    });
    return () => { active = false; };
  }, [applicationID, loadApplicationData, onError]);

  useEffect(() => {
    let active = true;
    loadGitHubData(applicationID).catch(reason => {
      if (active) onError(reason instanceof Error ? reason.message : "Could not load GitHub integration");
    });
    return () => { active = false; };
  }, [applicationID, loadGitHubData, onError]);

  useEffect(() => {
    let active = true;
    if (!environmentID) {
      setConfiguredVariableNames([]);
      return () => { active = false; };
    }
    request<Envelope<Array<{ name: string }>>>(token, `/applications/${applicationID}/environments/${environmentID}/variables`)
      .then(result => { if (active) setConfiguredVariableNames((result.data || []).map(item => item.name)); })
      .catch(reason => { if (active) onError(reason instanceof Error ? reason.message : "Could not load environment variable names"); });
    return () => { active = false; };
  }, [applicationID, environmentID, onError, token]);

  useEffect(() => {
    if (!deployments.some(item => item.status === "queued" || item.status === "deploying") &&
      !domains.some(item => item.status === "provisioning" || item.status === "removing")) return;
    const interval = window.setInterval(() => {
      if (applicationID) {
        loadApplicationData(applicationID).catch(reason => onError(reason instanceof Error ? reason.message : "Could not refresh deployments"));
      }
    }, 4000);
    return () => window.clearInterval(interval);
  }, [applicationID, deployments, domains, loadApplicationData, onError]);

  async function createApplication(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      const created = await request<{ id: string }>(token, "/applications", { method: "POST", body: JSON.stringify({ name: applicationName }) });
      setApplicationID(created.id);
      setApplicationName("");
      setStep(2);
      await loadApplications();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create application");
    } finally {
      setBusy(false);
    }
  }

  async function createEnvironment(event: FormEvent) {
    event.preventDefault();
    if (!applicationID) return;
    setBusy(true);
    try {
      const created = await request<{ id: string }>(token, `/applications/${applicationID}/environments`, {
        method: "POST",
        body: JSON.stringify({ name: environmentName, environment_type: environmentType, server_id: serverID }),
      });
      setEnvironmentName("");
      await loadApplicationData(applicationID);
      setEnvironmentID(created.id);
      setStep(3);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create environment");
    } finally {
      setBusy(false);
    }
  }

  async function createDeployment(event: FormEvent) {
    event.preventDefault();
    if (!applicationID || !environmentID) return;
    setBusy(true);
    const idempotencyKey = deploymentIdempotencyKey || crypto.randomUUID();
    setDeploymentIdempotencyKey(idempotencyKey);
    try {
      await request(token, `/applications/${applicationID}/deployments`, {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
        body: JSON.stringify({
          environment_id: environmentID,
          image,
          container_port: Number(containerPort),
          host_port: hostPort ? Number(hostPort) : 0,
        }),
      });
      setImage("");
      setDeploymentIdempotencyKey("");
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create deployment");
    } finally {
      setBusy(false);
    }
  }

  async function createComposeDeployment(event: FormEvent) {
    event.preventDefault();
    if (!applicationID || !environmentID) return;
    setBusy(true);
    const idempotencyKey = composeIdempotencyKey || crypto.randomUUID();
    setComposeIdempotencyKey(idempotencyKey);
    try {
      await request(token, `/applications/${applicationID}/deployments`, {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
        body: JSON.stringify({ environment_id: environmentID, compose_yaml: composeYAML }),
      });
      setComposeYAML("");
      setComposeIdempotencyKey("");
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create Compose deployment");
    } finally {
      setBusy(false);
    }
  }

  async function uploadArtifact(event: FormEvent) {
    event.preventDefault();
    if (!applicationID || !artifactFile) return;
    setBusy(true);
    const idempotencyKey = artifactIdempotencyKey || crypto.randomUUID();
    setArtifactIdempotencyKey(idempotencyKey);
    const form = new FormData();
    form.append("file", artifactFile, artifactFile.name);
    try {
      await request(token, `/applications/${applicationID}/artifacts`, {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
        body: form,
      });
      if (artifactFileInput.current) artifactFileInput.current.value = "";
      setArtifactFile(null);
      setArtifactIdempotencyKey("");
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not upload ZIP artifact");
    } finally {
      setBusy(false);
    }
  }

  async function beginGitHubInstall() {
    setBusy(true);
    try {
      const result = await request<{ url: string }>(token, "/github/installations", { method: "POST" });
      window.location.assign(result.url);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not start GitHub App installation");
      setBusy(false);
    }
  }

  async function selectGitHubInstallation(value: string) {
    setGitHubInstallationID(value);
    setGitHubRepositoryID("");
    setGitHubBranch("");
    setGitHubRepositories([]);
    if (!value) return;
    setBusy(true);
    try {
      const result = await request<Envelope<GitHubRepository[]>>(
        token, `/github/installations/${value}/repositories`,
      );
      setGitHubRepositories(result.data || []);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not list GitHub repositories");
    } finally {
      setBusy(false);
    }
  }

  async function connectGitHubRepository(event: FormEvent) {
    event.preventDefault();
    if (!applicationID || !githubInstallationID || !githubRepositoryID || !githubEnvironmentID) return;
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/github`, {
        method: "POST",
        body: JSON.stringify({
          installation_id: Number(githubInstallationID),
          repository_id: Number(githubRepositoryID),
          branch: githubBranch,
          environment_id: githubEnvironmentID,
        }),
      });
      await loadGitHubData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not connect GitHub repository");
    } finally {
      setBusy(false);
    }
  }

  async function disconnectGitHubRepository() {
    if (!applicationID) return;
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/github`, { method: "DELETE" });
      setGitHubConnection(null);
      setGitHubRepositoryID("");
      setGitHubBranch("");
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not disconnect GitHub repository");
    } finally {
      setBusy(false);
    }
  }

  async function createDomain(event: FormEvent) {
    event.preventDefault();
    if (!applicationID || !domainDeploymentID) return;
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/domains`, {
        method: "POST",
        body: JSON.stringify({ domain: domainName, deployment_id: domainDeploymentID }),
      });
      setDomainName("");
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create domain mapping");
    } finally {
      setBusy(false);
    }
  }

  async function verifyDomain(domainID: string) {
    if (!applicationID) return;
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/domains/${domainID}/verify`, { method: "POST" });
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not verify domain ownership");
    } finally {
      setBusy(false);
    }
  }

  async function removeDomain(domainID: string) {
    if (!applicationID) return;
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/domains/${domainID}`, { method: "DELETE" });
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not remove domain");
    } finally {
      setBusy(false);
    }
  }

  async function deleteArtifact(artifactID: string) {
    if (!applicationID) return;
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/artifacts/${artifactID}`, { method: "DELETE" });
      await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not delete ZIP artifact");
    } finally {
      setBusy(false);
    }
  }

  async function loadLogs(deploymentID: string) {
    try {
      const result = await request<Envelope<Log[]>>(token, `/deployments/${deploymentID}/logs`);
      setLogs(result.data || []);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not load deployment logs");
    }
  }

  async function saveEnvironmentVariables(event: FormEvent) {
    event.preventDefault();
    if (!applicationID || !environmentID) return;
    let values: unknown;
    try {
      values = JSON.parse(environmentVariablesJSON);
    } catch {
      onError("Environment variables must be valid JSON.");
      return;
    }
    if (typeof values !== "object" || values === null || Array.isArray(values) ||
      Object.values(values).some(value => typeof value !== "string")) {
      onError("Environment variables must be a JSON object with string values.");
      return;
    }
    setBusy(true);
    try {
      await request(token, `/applications/${applicationID}/environments/${environmentID}/variables`, {
        method: "PUT",
        body: JSON.stringify({ values }),
      });
      setConfiguredVariableNames(Object.keys(values));
      setEnvironmentVariablesJSON("{}");
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not save environment variables");
    } finally {
      setBusy(false);
    }
  }

  async function rollbackDeployment(deploymentID: string) {
    const idempotencyKey = rollbackKeys[deploymentID] || crypto.randomUUID();
    setRollbackKeys(current => ({ ...current, [deploymentID]: idempotencyKey }));
    setBusy(true);
    try {
      await request(token, `/deployments/${deploymentID}/rollback`, {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
      });
      setRollbackKeys(current => {
        const next = { ...current };
        delete next[deploymentID];
        return next;
      });
      if (applicationID) await loadApplicationData(applicationID);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not queue rollback");
    } finally {
      setBusy(false);
    }
  }

  const selectedApplication = applications.find(item => item.id === applicationID);
  const selectedEnvironment = environments.find(item => item.id === environmentID);

  return (
    <div className="deployment-workspace">
      <div className="welcome-row">
        <div>
          <h2>Deploy an application</h2>
          <p>Follow the steps to choose an app, select a server environment and deploy.</p>
        </div>
        <button className="button secondary" onClick={() => loadApplications().catch(reason => onError(reason instanceof Error ? reason.message : "Could not load applications"))}>Refresh</button>
      </div>

      <nav className="deployment-stepper" aria-label="Deployment steps">
        {([
          [1, "Application", "Create or choose an app"],
          [2, "Environment", "Choose a server"],
          [3, "Deploy", "Select a deployment method"],
        ] as const).map(([stepNumber, title, description]) => (
          <button
            key={stepNumber}
            className={`deployment-step${step === stepNumber ? " active" : ""}${step > stepNumber ? " complete" : ""}`}
            aria-current={step === stepNumber ? "step" : undefined}
            disabled={(stepNumber === 2 && !applicationID) || (stepNumber === 3 && (!applicationID || !environmentID))}
            onClick={() => setStep(stepNumber)}
          >
            <span className="deployment-step-number">{step > stepNumber ? "✓" : stepNumber}</span>
            <span className="deployment-step-copy"><strong>{title}</strong><small>{description}</small></span>
          </button>
        ))}
      </nav>

      {step === 1 && (
        <section className="panel deployment-panel">
          <div className="panel-title">
            <div><h2>Step 1 · Choose an application</h2><p>An application keeps its environments and deployment history together.</p></div>
          </div>
          <div className="deployment-setup">
            <label>Existing application
              <select aria-label="Selected application" value={applicationID} onChange={event => {
                setApplicationID(event.target.value);
                setEnvironmentID("");
              }}>
                <option value="">Select an application</option>
                {applications.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
              </select>
            </label>
            <span className="setup-or">or create a new one</span>
            <form className="deployment-create-app" onSubmit={createApplication}>
              <label>New application name<input required maxLength={150} value={applicationName} onChange={event => setApplicationName(event.target.value)} placeholder="e.g. payments-api" /></label>
              <button className="button primary" disabled={busy}>Create application</button>
            </form>
            <div className="deployment-step-actions">
              <span className="muted">{applications.length} application{applications.length === 1 ? "" : "s"} available</span>
              <button className="button primary" disabled={!applicationID} onClick={() => setStep(2)}>Continue to environment</button>
            </div>
          </div>
        </section>
      )}

      {step === 2 && applicationID && (
        <section className="panel deployment-panel">
          <div className="panel-title">
            <div><h2>Step 2 · Choose an environment</h2><p>Environments target an online server that has a registered Agent.</p></div>
            <span className="step-context">{selectedApplication?.name}</span>
          </div>
          <div className="deployment-setup">
            {environments.length > 0 && (
              <label>Existing environment
                <select aria-label="Existing environment" value={environmentID} onChange={event => setEnvironmentID(event.target.value)}>
                  <option value="">Select an environment</option>
                  {environments.map(item => <option key={item.id} value={item.id}>{item.name} · {item.environment_type} · {item.server_name || "Server unavailable"}</option>)}
                </select>
              </label>
            )}
            {!servers.some(item => item.status === "online") && (
              <div className="deployment-callout warning">
                <strong>No online servers are available.</strong>
                <span>Open Servers, register an Agent and wait for it to come online before creating an environment.</span>
              </div>
            )}
            <div className="deployment-subheading">
              <h3>{environments.length ? "Or create another environment" : "Create your first environment"}</h3>
              <p>For a first deployment, a Production environment is a good place to start.</p>
            </div>
            <form className="deployment-form" onSubmit={createEnvironment}>
              <label>Environment name<input required maxLength={50} value={environmentName} onChange={event => setEnvironmentName(event.target.value)} placeholder="production" /></label>
              <label>Type<select value={environmentType} onChange={event => setEnvironmentType(event.target.value)}><option value="development">Development</option><option value="staging">Staging</option><option value="production">Production</option></select></label>
              <label>Server<select required value={serverID} onChange={event => setServerID(event.target.value)}><option value="">Select an online server</option>{servers.map(item => <option key={item.id} value={item.id} disabled={item.status !== "online"}>{item.name} ({item.status})</option>)}</select></label>
              <button className="button primary" disabled={busy || !serverID}>Create environment</button>
            </form>
            <div className="deployment-step-actions">
              <button className="button secondary" onClick={() => setStep(1)}>Back</button>
              <button className="button primary" disabled={!environmentID} onClick={() => setStep(3)}>Continue to deployment</button>
            </div>
          </div>
        </section>
      )}

      {step === 3 && applicationID && environmentID && (
        <>
          <section className="panel deployment-panel">
            <div className="panel-title">
              <div><h2>Step 3 · Choose how to deploy</h2><p>Pick a method supported for direct deployment today.</p></div>
              <span className="step-context">{selectedApplication?.name} / {selectedEnvironment?.name}</span>
            </div>
            <div className="deployment-setup">
              <div className="deployment-summary">
                <span>Deploying to</span>
                <strong>{selectedEnvironment?.server_name || "Selected server"} <span>·</span> {selectedEnvironment?.name}</strong>
                <button className="text-link" onClick={() => setStep(2)}>Change environment</button>
              </div>
              <div className="deployment-methods" role="group" aria-label="Deployment method">
                <button className={`deployment-method${deploymentMethod === "image" ? " active" : ""}`} aria-pressed={deploymentMethod === "image"} onClick={() => setDeploymentMethod("image")}>
                  <span className="deployment-method-icon">▣</span>
                  <span><strong>Docker image</strong><small>Deploy a published Docker Hub image. Recommended for most apps.</small></span>
                  <span className="method-badge ready">Ready</span>
                </button>
                <button className={`deployment-method${deploymentMethod === "compose" ? " active" : ""}`} aria-pressed={deploymentMethod === "compose"} onClick={() => setDeploymentMethod("compose")}>
                  <span className="deployment-method-icon">▤</span>
                  <span><strong>Restricted Compose</strong><small>Deploy multiple prebuilt images using the supported Compose subset.</small></span>
                  <span className="method-badge ready">Ready</span>
                </button>
              </div>

              {deploymentMethod === "image" ? (
                <section className="deployment-method-form">
                  <div className="deployment-subheading">
                    <h3>Docker image deployments</h3>
                    <p>Use a public Docker Hub image. Published host ports are bound to localhost only.</p>
                  </div>
                  <form className="deployment-form" onSubmit={createDeployment}>
                    <label>Docker Hub image<input required maxLength={512} value={image} onChange={event => { setImage(event.target.value); setDeploymentIdempotencyKey(""); }} placeholder="nginx:stable" /></label>
                    <label>Container port<input required type="number" min={1} max={65535} value={containerPort} onChange={event => { setContainerPort(event.target.value); setDeploymentIdempotencyKey(""); }} /></label>
                    <label>Host port (optional)<input type="number" min={1} max={65535} value={hostPort} onChange={event => { setHostPort(event.target.value); setDeploymentIdempotencyKey(""); }} placeholder="Assigned automatically" /></label>
                    <button className="button primary" disabled={busy || !environmentID}>{busy ? "Starting deployment…" : "Deploy image"}</button>
                  </form>
                </section>
              ) : (
                <section className="deployment-method-form">
                  <div className="deployment-subheading">
                    <h3>Restricted Docker Compose</h3>
                    <p>Prebuilt Docker Hub images only. Builds, commands, volumes, host networking, privileged mode and inline environment values are not allowed.</p>
                  </div>
                  <form className="deployment-form compose-deployment-form" onSubmit={createComposeDeployment}>
                    <label>Compose YAML
                      <textarea rows={9} required maxLength={65536} value={composeYAML} onChange={event => { setComposeYAML(event.target.value); setComposeIdempotencyKey(""); }} placeholder={'services:\n  web:\n    image: nginx:stable\n    ports:\n      - "8080:80"'} />
                    </label>
                    <button className="button primary" disabled={busy || !environmentID}>{busy ? "Starting deployment…" : "Deploy Compose"}</button>
                  </form>
                </section>
              )}
              <div className="deployment-callout">
                <strong>What happens next?</strong>
                <span>InfraPilot queues the deployment, the Agent applies it, and the result appears in Deployment history below. You can inspect logs or roll back a successful image deployment.</span>
              </div>
            </div>
          </section>

          <details className="deployment-advanced">
            <summary>Optional: source integrations, environment variables and domains</summary>
            <div className="deployment-advanced-content">
              <section className="panel deployment-panel">
                <div className="panel-title"><div><h2>Environment variables</h2><p>Values are encrypted at rest and never returned after saving. Saving replaces the complete set.</p></div></div>
                <div className="deployment-setup">
                  <p className="muted">Configured names: {configuredVariableNames.length ? configuredVariableNames.join(", ") : "none"}</p>
                  <form className="deployment-form" onSubmit={saveEnvironmentVariables}>
                    <label>Complete variable set (JSON)<textarea rows={7} value={environmentVariablesJSON} onChange={event => setEnvironmentVariablesJSON(event.target.value)} placeholder={'{"NODE_ENV":"production","API_KEY":"secret"}'} /></label>
                    <button className="button primary" disabled={busy || !environmentID}>Save variables</button>
                  </form>
                </div>
              </section>

              <section className="panel deployment-panel">
                <div className="panel-title"><div><h2>Custom domains</h2><p>Verify DNS ownership before creating a Caddy route. Requires an eligible successful image deployment, a configured managed-host Caddy and public DNS/ports 80 and 443.</p></div></div>
                <div className="deployment-setup">
                  <form className="deployment-form" onSubmit={createDomain}>
                    <label>Domain<input required maxLength={253} value={domainName} onChange={event => setDomainName(event.target.value)} placeholder="app.example.com" /></label>
                    <label>Successful image deployment<select required value={domainDeploymentID} onChange={event => setDomainDeploymentID(event.target.value)}>
                      <option value="">Select a deployment</option>
                      {deployments.filter(item => item.status === "succeeded" && item.deployment_type === "image" && item.host_port).map(item => <option key={item.id} value={item.id}>{item.image} · 127.0.0.1:{item.host_port}</option>)}
                    </select></label>
                    <button className="button primary" disabled={busy || !domainDeploymentID}>Add domain</button>
                  </form>
                  <div className="table-wrap"><table><thead><tr><th>DOMAIN / DNS PROOF</th><th>STATUS</th><th>ERROR</th><th /></tr></thead><tbody>
                    {domains.map(item => <tr key={item.id}>
                      <td><strong>{item.domain}</strong>{item.status === "pending_dns" && <p className="muted">Create TXT record <code>{item.challenge_name}</code> with value <code>{`infrapilot-domain-verification=${item.challenge_value}`}</code></p>}</td>
                      <td><span className={`badge ${item.status}`}>{item.status}</span></td><td>{item.error || "—"}</td>
                      <td>{item.status === "pending_dns" && <button className="table-action" disabled={busy} onClick={() => verifyDomain(item.id)}>Verify DNS</button>}
                        {item.status !== "removing" && <button className="table-action" disabled={busy} onClick={() => removeDomain(item.id)}>Remove</button>}</td>
                    </tr>)}
                    {!domains.length && <tr><td colSpan={4}>No custom domains mapped.</td></tr>}
                  </tbody></table></div>
                </div>
              </section>

              <section className="panel deployment-panel">
                <div className="panel-title"><div><h2>GitHub App repository</h2><p>Connect a repository to record verified push events; automatic source build/deploy is not available yet.</p></div>
                  <button className="button secondary" disabled={busy} onClick={() => beginGitHubInstall()}>Install GitHub App</button>
                </div>
                <div className="deployment-setup">
                  <div className="deployment-callout warning">
                    <strong>Repository connection only</strong>
                    <span>Pushes are verified and recorded, but source execution and automatic deployment remain disabled until the isolated build sandbox is ready.</span>
                  </div>
                  {githubConnection && <div className="deployment-controls">
                    <div><strong>{githubConnection.repository}</strong><p className="muted">Branch: {githubConnection.branch} · Environment: {environments.find(item => item.id === githubConnection.environment_id)?.name || "Unavailable"}</p></div>
                    <button className="button secondary" disabled={busy} onClick={() => disconnectGitHubRepository()}>Disconnect repository</button>
                  </div>}
                  <form className="deployment-form" onSubmit={connectGitHubRepository}>
                    <label>Installed account<select required value={githubInstallationID} onChange={event => selectGitHubInstallation(event.target.value)}>
                      <option value="">Select an active installation</option>
                      {githubInstallations.filter(item => item.status === "active").map(item => <option key={item.installation_id} value={item.installation_id}>{item.account_login} ({item.account_type})</option>)}
                    </select></label>
                    <label>Repository<select required value={githubRepositoryID} onChange={event => {
                      const selected = githubRepositories.find(item => String(item.id) === event.target.value);
                      setGitHubRepositoryID(event.target.value);
                      setGitHubBranch(selected?.default_branch || "");
                    }}>
                      <option value="">Select a repository</option>
                      {githubRepositories.map(item => <option key={item.id} value={item.id}>{item.full_name}</option>)}
                    </select></label>
                    <label>Push branch<input required maxLength={255} value={githubBranch} onChange={event => setGitHubBranch(event.target.value)} placeholder="main" /></label>
                    <label>Deployment environment<select required value={githubEnvironmentID} onChange={event => setGitHubEnvironmentID(event.target.value)}>
                      <option value="">Select an environment</option>
                      {environments.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
                    </select></label>
                    <button className="button primary" disabled={busy || !githubInstallationID || !githubRepositoryID || !githubEnvironmentID}>Connect repository</button>
                  </form>
                </div>
              </section>

              <section className="panel deployment-panel">
                <div className="panel-title"><div><h2>ZIP source artifacts</h2><p>Validated and stored privately; archives are not extracted, built or deployed.</p></div><span className="muted">{artifacts.length} recent</span></div>
                <div className="deployment-setup">
                  <form className="deployment-form" onSubmit={uploadArtifact}>
                    <label>ZIP source archive<input ref={artifactFileInput} type="file" accept=".zip,application/zip" required onChange={event => {
                      setArtifactFile(event.target.files?.[0] || null);
                      setArtifactIdempotencyKey("");
                    }} /></label>
                    <p className="muted">Maximum 50 MiB compressed, 250 MiB expanded and 10,000 entries; 1 GiB/100 artifacts per application.</p>
                    <button className="button primary" disabled={busy || !artifactFile}>Upload ZIP</button>
                  </form>
                  <div className="table-wrap"><table><thead><tr><th>FILE</th><th>SIZE</th><th>CONTENTS</th><th>SHA-256</th><th>UPLOADED</th><th /></tr></thead><tbody>
                    {artifacts.map(item => <tr key={item.id}>
                      <td>{item.filename}</td><td>{formatBytes(item.size_bytes)}</td><td>{item.file_count} files · {formatBytes(item.expanded_size_bytes)} expanded</td>
                      <td><code>{item.checksum_sha256.slice(0, 16)}…</code></td><td>{new Date(item.created_at).toLocaleString()}</td>
                      <td><button className="table-action" disabled={busy} onClick={() => deleteArtifact(item.id)}>Delete</button></td>
                    </tr>)}
                    {!artifacts.length && <tr><td colSpan={6}>No source ZIP artifacts uploaded.</td></tr>}
                  </tbody></table></div>
                </div>
              </section>
            </div>
          </details>
        </>
      )}

      {applicationID && step !== 3 && deployments.length > 0 && (
        <section className="panel deployment-panel">
          <div className="panel-title"><div><h2>Recent deployment history</h2><p>Previous deployments for {selectedApplication?.name}.</p></div>
            <button className="text-link" onClick={() => { setEnvironmentID(current => current || environments[0]?.id || ""); setStep(3); }}>Start a deployment</button>
          </div>
          <DeploymentHistory deployments={deployments} logs={logs} busy={busy} onLoadLogs={loadLogs} onRollback={rollbackDeployment} />
        </section>
      )}

      {applicationID && step === 3 && (
        <section className="panel deployment-panel">
          <div className="panel-title"><div><h2>Deployment history</h2><p>Track progress, inspect logs or roll back a successful image deployment.</p></div><span className="muted">{deployments.length} recent</span></div>
          <DeploymentHistory deployments={deployments} logs={logs} busy={busy} onLoadLogs={loadLogs} onRollback={rollbackDeployment} />
        </section>
      )}
    </div>
  );
}

function DeploymentHistory({
  deployments,
  logs,
  busy,
  onLoadLogs,
  onRollback,
}: {
  deployments: Deployment[];
  logs: Log[];
  busy: boolean;
  onLoadLogs: (deploymentID: string) => void;
  onRollback: (deploymentID: string) => void;
}) {
  return (
    <>
      <div className="table-wrap"><table><thead><tr><th>IMAGE / METHOD</th><th>ENVIRONMENT</th><th>STATUS</th><th>PORTS</th><th>CREATED</th><th /></tr></thead><tbody>
        {deployments.map(item => <tr key={item.id}>
          <td>{item.image || (item.deployment_type === "compose" ? "Restricted Compose" : item.deployment_type)}</td>
          <td>{item.environment_name}</td>
          <td><span className={`badge ${item.status}`}>{item.status}</span>{item.error && <div className="job-error">{item.error}</div>}</td>
          <td>{item.host_port ? `127.0.0.1:${item.host_port} → ${item.container_port}` : item.container_port ? `container:${item.container_port}` : "—"}</td>
          <td>{new Date(item.created_at).toLocaleString()}</td>
          <td><button className="table-action" onClick={() => onLoadLogs(item.id)}>Logs</button>
            {item.status === "succeeded" && item.deployment_type === "image" && <button className="table-action" disabled={busy} onClick={() => onRollback(item.id)}>Rollback to this version</button>}</td>
        </tr>)}
        {!deployments.length && <tr><td colSpan={6}>No deployments yet. Choose a method above to deploy your first release.</td></tr>}
      </tbody></table></div>
      {logs.length > 0 && <div className="deployment-logs">{logs.map(item => <p key={item.id}><span>{new Date(item.created_at).toLocaleTimeString()} · {item.level}</span> {item.message}</p>)}</div>}
    </>
  );
}
