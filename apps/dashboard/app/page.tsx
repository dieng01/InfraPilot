"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { chartPolyline, formatBytes, percentage } from "./dashboard-utils";
import DeploymentsView from "./deployments-view";
import MonitoringView from "./monitoring-view";

const API = process.env.NEXT_PUBLIC_API_URL || "/api/v1";

type Server = {
  id: string;
  name: string;
  hostname: string;
  status: string;
  os?: string;
  last_seen_at?: string | null;
};
type ServerDetail = {
  id: string;
  name: string;
  hostname: string;
  status: string;
  os?: { name: string; version: string; architecture: string };
  agent_version?: string;
  last_seen_at?: string | null;
};
type ServerRegistration = {
  registration_token: string;
  server_name: string;
  expires_at: string;
  agent_server_url: string;
  ca_certificate_pem: string;
};
type Metric = {
  cpu_usage: number;
  memory_used: number;
  memory_total: number;
  disk_used: number;
  disk_total: number;
  network_rx: number;
  network_tx: number;
  collected_at: string;
};
type Service = {
  service_name: string;
  service_status: string;
  enabled: boolean;
  updated_at: string;
};
type Container = {
  container_id: string;
  names: string[];
  image: string;
  state: string;
  status: string;
};
type ListeningPort = {
  protocol: "tcp" | "udp";
  address: string;
  port: number;
  pid: number;
};
type Process = {
  pid: number;
  name: string;
  status: string;
};
type FirewallRule = { detail: string };
type FirewallProvider = {
  name: string;
  status: string;
  rules: FirewallRule[];
  truncated: boolean;
};
type FirewallSnapshot = {
  status: string;
  providers: FirewallProvider[];
  truncated: boolean;
  collected_at: string | null;
};
type Job = {
  id: string;
  type: string;
  status: string;
  error: string;
  result: unknown;
  created_at: string;
  updated_at: string;
};
type Tab = "overview" | "metrics" | "network" | "services" | "processes" | "ports" | "containers" | "firewall" | "logs" | "settings" | "jobs";
type ServerSetupStep = 1 | 2 | 3 | 4;
type MetricsTimeRange = "15m" | "1h" | "6h" | "24h" | "all" | "custom";
type MetricsCategory = "all" | "cpu" | "memory" | "disk" | "network";
type Session = {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  user_agent: string;
  ip_address: string;
  current: boolean;
};
type Envelope<T> = { data: T };
type ProcessEnvelope = Envelope<Process[]> & { truncated?: boolean; collected_at?: string | null };
type PortEnvelope = Envelope<ListeningPort[]> & { truncated?: boolean; collected_at?: string | null };

let refreshRequest: Promise<string | null> | null = null;

function refreshAccessToken(): Promise<string | null> {
  if (!refreshRequest) {
    refreshRequest = fetch(`${API}/auth/refresh`, { method: "POST", credentials: "same-origin" })
      .then(async response => {
        if (!response.ok) return null;
        const body = await response.json() as { access_token?: string };
        if (!body.access_token) throw new Error("Refresh response omitted access token");
        localStorage.setItem("infrapilot_token", body.access_token);
        window.dispatchEvent(new CustomEvent("infrapilot:token", { detail: body.access_token }));
        return body.access_token;
      })
      .finally(() => { refreshRequest = null; });
  }
  return refreshRequest;
}

async function apiRequest<T>(token: string, path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  let response = await fetch(`${API}${path}`, { ...options, headers, credentials: "same-origin" });
  if (response.status === 401 && !path.startsWith("/auth/")) {
    const refreshedToken = await refreshAccessToken();
    if (refreshedToken) {
      headers.set("Authorization", `Bearer ${refreshedToken}`);
      response = await fetch(`${API}${path}`, { ...options, headers, credentials: "same-origin" });
    } else {
      localStorage.removeItem("infrapilot_token");
      window.dispatchEvent(new Event("infrapilot:logout"));
    }
  }
  if (response.status === 204) return undefined as T;
  const body: unknown = await response.json();
  if (!response.ok) {
    const message = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string"
      ? body.error
      : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return body as T;
}

function MetricChart({ title, values, color, suffix = "%" }: { title: string; values: number[]; color: string; suffix?: string }) {
  const points = chartPolyline(values);
  const current = values.length ? values[values.length - 1] : 0;
  return (
    <article className="chart-card">
      <div className="chart-heading"><div><p>{title}</p><strong>{current.toFixed(1)}{suffix}</strong></div><span className="chart-dot" style={{ background: color }} /></div>
      {values.length ? (
        <svg className="chart" viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`${title} history`}>
          {[25, 50, 75].map(line => <line key={line} x1="0" x2="100" y1={line} y2={line} className="chart-grid" />)}
          <polyline points={points} fill="none" stroke={color} strokeWidth="2" vectorEffect="non-scaling-stroke" />
        </svg>
      ) : <div className="chart-empty">No metric samples yet</div>}
      <div className="chart-axis"><span>Oldest</span><span>Latest</span></div>
    </article>
  );
}

function shellQuote(value: string) {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function isAgentEndpointValid(endpoint: string) {
  try {
    const url = new URL(endpoint);
    return url.protocol === "https:" && url.pathname === "/" && !url.search && !url.hash &&
      !url.username && !url.password;
  } catch {
    return false;
  }
}

function isLoopbackEndpoint(endpoint: string) {
  try {
    const hostname = new URL(endpoint).hostname.toLowerCase().replace(/^\[|\]$/g, "");
    return hostname === "localhost" || hostname === "::1" || hostname.startsWith("127.");
  } catch {
    return false;
  }
}

export default function Page() {
  const [token, setToken] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authMode, setAuthMode] = useState<"signIn" | "forgotPassword" | "resetPassword">("signIn");
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [health, setHealth] = useState("checking");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(false);
  const [servers, setServers] = useState<Server[]>([]);
  const [selectedServerID, setSelectedServerID] = useState("");
  const [showServerSetup, setShowServerSetup] = useState(false);
  const [registrationName, setRegistrationName] = useState("");
  const [registration, setRegistration] = useState<ServerRegistration | null>(null);
  const [registrationStep, setRegistrationStep] = useState<ServerSetupStep>(1);
  const [agentVersion, setAgentVersion] = useState("");
  const [agentEndpoint, setAgentEndpoint] = useState("");
  const [registrationStatus, setRegistrationStatus] = useState<Server | null>(null);
  const [workspaceView, setWorkspaceView] = useState<"overview" | "deployments" | "sessions" | "monitoring">("overview");
  const [sessions, setSessions] = useState<Session[]>([]);
  const [server, setServer] = useState<ServerDetail | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [metrics, setMetrics] = useState<Metric[]>([]);
  const [metricsTimeRange, setMetricsTimeRange] = useState<MetricsTimeRange>("all");
  const [metricsStartDate, setMetricsStartDate] = useState("");
  const [metricsEndDate, setMetricsEndDate] = useState("");
  const [metricsCategory, setMetricsCategory] = useState<MetricsCategory>("all");
  const [services, setServices] = useState<Service[]>([]);
  const [serviceNameFilter, setServiceNameFilter] = useState("");
  const [serviceStatusFilter, setServiceStatusFilter] = useState("");
  const [processes, setProcesses] = useState<Process[]>([]);
  const [processesTruncated, setProcessesTruncated] = useState(false);
  const [listeningPorts, setListeningPorts] = useState<ListeningPort[]>([]);
  const [portsTruncated, setPortsTruncated] = useState(false);
  const [firewall, setFirewall] = useState<FirewallSnapshot | null>(null);
  const [containers, setContainers] = useState<Container[]>([]);
  const [selectedContainerID, setSelectedContainerID] = useState("");
  const [containerLogs, setContainerLogs] = useState("");
  const [logSource, setLogSource] = useState<"container" | "service">("container");
  const [selectedServiceName, setSelectedServiceName] = useState("");
  const [serviceLogs, setServiceLogs] = useState("");
  const [serverName, setServerName] = useState("");
  const [jobs, setJobs] = useState<Job[]>([]);
  const [busyAction, setBusyAction] = useState("");

  useEffect(() => {
    let active = true;
    const handleTokenRefresh = (event: Event) => {
      const value = (event as CustomEvent<string>).detail;
      if (typeof value === "string") setToken(value);
    };
    const handleLogout = () => {
      setToken("");
      setSelectedServerID("");
      setWorkspaceView("overview");
      setServers([]);
      setSessions([]);
      setRegistration(null);
      setRegistrationStatus(null);
      setShowServerSetup(false);
    };
    window.addEventListener("infrapilot:token", handleTokenRefresh);
    window.addEventListener("infrapilot:logout", handleLogout);
    const query = new URLSearchParams(window.location.search);
    const pendingResetToken = new URLSearchParams(window.location.hash.slice(1)).get("reset_token") || query.get("reset_token");
    if (pendingResetToken) {
      setResetToken(pendingResetToken);
      setAuthMode("resetPassword");
      window.history.replaceState({}, "", window.location.pathname);
    }
    const storedToken = localStorage.getItem("infrapilot_token");
    if (storedToken) {
      setToken(storedToken);
    } else {
      void refreshAccessToken().then(value => {
        if (active && value) setToken(value);
      }).catch(reason => {
        if (active) setError(reason instanceof Error ? reason.message : "Could not restore session");
      });
    }
    return () => {
      active = false;
      window.removeEventListener("infrapilot:token", handleTokenRefresh);
      window.removeEventListener("infrapilot:logout", handleLogout);
    };
  }, []);

  useEffect(() => {
    let active = true;
    fetch(`${API}/health`)
      .then(async response => {
        if (!response.ok) throw new Error(`Health check failed (${response.status})`);
        return response.json() as Promise<{ status: string }>;
      })
      .then(value => { if (active) setHealth(value.status); })
      .catch(() => { if (active) setHealth("unavailable"); });
    return () => { active = false; };
  }, []);

  const loadServers = useCallback(async () => {
    const response = await apiRequest<Envelope<Server[]>>(token, "/servers");
    const loadedServers = response.data || [];
    setServers(loadedServers);
    return loadedServers;
  }, [token]);

  const loadListeningPorts = useCallback(async (serverID: string) => {
    const response = await apiRequest<PortEnvelope>(token, `/servers/${serverID}/ports/inventory`);
    setListeningPorts(response.data || []);
    setPortsTruncated(response.truncated === true);
  }, [token]);

  const loadFirewall = useCallback(async (serverID: string) => {
    const response = await apiRequest<FirewallSnapshot>(token, `/servers/${serverID}/firewall/inventory`);
    setFirewall(response);
  }, [token]);

  const loadJobs = useCallback(async (serverID: string) => {
    const response = await apiRequest<Envelope<Job[]>>(token, `/jobs?server_id=${encodeURIComponent(serverID)}`);
    setJobs(response.data || []);
  }, [token]);

  const loadSessions = useCallback(async () => {
    const response = await apiRequest<Envelope<Session[]>>(token, "/auth/sessions");
    setSessions(response.data || []);
  }, [token]);

  const loadMetrics = useCallback(async (serverID: string, limit = 120) => {
    const response = await apiRequest<Envelope<Metric[]>>(token, `/servers/${serverID}/metrics?limit=${limit}`);
    setMetrics(response.data || []);
  }, [token]);

  const loadServices = useCallback(async (serverID: string) => {
    const response = await apiRequest<Envelope<Service[]>>(token, `/servers/${serverID}/services/inventory`);
    setServices(response.data || []);
  }, [token]);

  const loadContainers = useCallback(async (serverID: string) => {
    const response = await apiRequest<Envelope<Container[]>>(token, `/servers/${serverID}/containers/inventory`);
    setContainers(response.data || []);
  }, [token]);

  const loadProcesses = useCallback(async (serverID: string) => {
    const response = await apiRequest<ProcessEnvelope>(token, `/servers/${serverID}/processes/inventory`);
    setProcesses(response.data || []);
    setProcessesTruncated(response.truncated === true);
  }, [token]);

  useEffect(() => {
    if (!token) return;
    let active = true;
    const refreshServers = () => loadServers().catch(reason => {
      if (active) setError(reason instanceof Error ? reason.message : "Could not load servers");
    });
    void refreshServers();
    const interval = window.setInterval(refreshServers, 15000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [token, loadServers]);

  useEffect(() => {
    if (!token || !selectedServerID) {
      setServer(null);
      return;
    }
    let active = true;
    const refreshServer = () => apiRequest<ServerDetail>(token, `/servers/${selectedServerID}`)
      .then(value => { if (active) setServer(value); })
      .catch(reason => { if (active) setError(reason instanceof Error ? reason.message : "Could not load server"); });
    void refreshServer();
    const interval = window.setInterval(refreshServer, 15000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [token, selectedServerID]);

  useEffect(() => {
    if (!token || workspaceView !== "sessions") return;
    let active = true;
    loadSessions().catch(reason => {
      if (active) setError(reason instanceof Error ? reason.message : "Could not load sessions");
    });
    return () => { active = false; };
  }, [token, workspaceView, loadSessions]);

  useEffect(() => {
    if (!token || !selectedServerID) return;
    let active = true;
    const loadTabData = async () => {
      try {
        if (tab === "metrics") {
          await loadMetrics(selectedServerID, 500);
        } else if (tab === "services") {
          await Promise.all([loadServices(selectedServerID), loadJobs(selectedServerID)]);
        } else if (tab === "processes") {
          await loadProcesses(selectedServerID);
        } else if (tab === "ports") {
          await loadListeningPorts(selectedServerID);
        } else if (tab === "firewall") {
          await Promise.all([loadFirewall(selectedServerID), loadJobs(selectedServerID)]);
        } else if (tab === "containers") {
          await Promise.all([loadContainers(selectedServerID), loadJobs(selectedServerID)]);
        } else if (tab === "logs") {
          await Promise.all([loadContainers(selectedServerID), loadServices(selectedServerID), loadJobs(selectedServerID)]);
        } else if (tab === "network") {
          await loadMetrics(selectedServerID);
        } else if (tab === "jobs") {
          await loadJobs(selectedServerID);
        } else {
          await loadMetrics(selectedServerID);
        }
      } catch (reason) {
        if (active) setError(reason instanceof Error ? reason.message : "Could not load server data");
      }
    };
    void loadTabData();
    if (tab === "metrics") {
      const interval = window.setInterval(() => {
        loadMetrics(selectedServerID, 500).catch(reason => {
          if (active) setError(reason instanceof Error ? reason.message : "Could not refresh metrics");
        });
      }, 15000);
      return () => {
        active = false;
        window.clearInterval(interval);
      };
    }
    return () => { active = false; };
  }, [token, selectedServerID, tab, loadMetrics, loadServices, loadProcesses, loadListeningPorts, loadFirewall, loadContainers, loadJobs]);

  useEffect(() => {
    setServerName(server?.name || "");
  }, [server]);

  async function login(event: FormEvent) {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const response = await fetch(`${API}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const body = await response.json() as { access_token?: string; error?: string };
      if (!response.ok || !body.access_token) throw new Error(body.error || `Login failed (${response.status})`);
      localStorage.setItem("infrapilot_token", body.access_token);
      setToken(body.access_token);
      setPassword("");
      setAuthMode("signIn");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  async function requestPasswordReset(event: FormEvent) {
  event.preventDefault();
  setError("");
  setNotice("");
  setLoading(true);
  try {
    const response = await fetch(`${API}/auth/password-reset/request`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    const body = await response.json() as { message?: string; error?: string };
    if (!response.ok) throw new Error(body.error || `Password reset request failed (${response.status})`);
    setNotice(body.message || "If the account exists, password reset instructions will be sent.");
    setAuthMode("signIn");
  } catch (reason) {
    setError(reason instanceof Error ? reason.message : "Could not request password reset");
  } finally {
    setLoading(false);
  }
  }

  async function confirmPasswordReset(event: FormEvent) {
  event.preventDefault();
  setError("");
  setNotice("");
  setLoading(true);
  try {
    const response = await fetch(`${API}/auth/password-reset/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: resetToken, password: newPassword }),
    });
    const body = await response.json() as { message?: string; error?: string };
    if (!response.ok) throw new Error(body.error || `Password reset failed (${response.status})`);
    setNotice(body.message || "Password updated. Sign in with your new password.");
    setNewPassword("");
    setResetToken("");
    setAuthMode("signIn");
  } catch (reason) {
    setError(reason instanceof Error ? reason.message : "Could not reset password");
  } finally {
    setLoading(false);
  }
  }

  async function logout() {
  setLoading(true);
  setError("");
  try {
    const response = await fetch(`${API}/auth/logout`, { method: "POST", credentials: "same-origin" });
    if (!response.ok) throw new Error(`Sign out failed (${response.status})`);
    localStorage.removeItem("infrapilot_token");
    setToken("");
    setSelectedServerID("");
    setWorkspaceView("overview");
    setServers([]);
    setSessions([]);
    setRegistration(null);
    setRegistrationStatus(null);
    setShowServerSetup(false);
  } catch (reason) {
    setError(reason instanceof Error ? reason.message : "Could not sign out");
  } finally {
    setLoading(false);
  }
  }

  async function revokeSession(sessionID: string) {
  setError("");
  try {
    await apiRequest<void>(token, `/auth/sessions/${sessionID}`, { method: "DELETE" });
    await loadSessions();
    setNotice("Session revoked.");
  } catch (reason) {
    setError(reason instanceof Error ? reason.message : "Could not revoke session");
  }
  }

  async function revokeAllSessions() {
  setError("");
  try {
    await apiRequest<void>(token, "/auth/sessions", { method: "DELETE" });
    localStorage.removeItem("infrapilot_token");
    setToken("");
    setSelectedServerID("");
    setWorkspaceView("overview");
    setServers([]);
    setSessions([]);
    setRegistration(null);
    setRegistrationStatus(null);
    setShowServerSetup(false);
  } catch (reason) {
    setError(reason instanceof Error ? reason.message : "Could not revoke sessions");
  }
  }

  function openServerSetup() {
    if (registrationStatus?.status === "online") {
      setRegistration(null);
      setRegistrationStatus(null);
      setRegistrationName("");
      setAgentVersion("");
      setAgentEndpoint("");
      setRegistrationStep(1);
    } else if (!registration) {
      setRegistrationStep(1);
    }
    setShowServerSetup(true);
    setError("");
    setNotice("");
  }

  async function createServerRegistration(event: FormEvent) {
    event.preventDefault();
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,149}$/.test(registrationName)) {
      setError("Use 1–150 ASCII letters, numbers, dots, underscores or hyphens; the name must start with a letter or number.");
      return;
    }
    if (servers.some(item => item.name.toLowerCase() === registrationName.toLowerCase())) {
      setError("A server with this name already exists. Choose a unique name; existing servers use the separate re-enrollment flow.");
      return;
    }
    setBusyAction("server-registration");
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<ServerRegistration>(token, "/servers/registration-tokens", {
        method: "POST",
        body: JSON.stringify({ server_name: registrationName }),
      });
      setRegistration(result);
      setRegistrationName(result.server_name);
      setAgentEndpoint(result.agent_server_url);
      setAgentVersion("");
      setRegistrationStatus(null);
      setRegistrationStep(2);
      setNotice("One-time registration token created. It expires in 15 minutes and can be used once.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create a server registration token");
    } finally {
      setBusyAction("");
    }
  }

  async function copyToClipboard(value: string, successMessage: string) {
    try {
      await navigator.clipboard.writeText(value);
      setError("");
      setNotice(successMessage);
    } catch (reason) {
      setError(reason instanceof Error ? `Could not copy to clipboard: ${reason.message}` : "Could not copy to clipboard");
    }
  }

  function downloadRegistrationCA() {
    if (!registration) return;
    const blob = new Blob([registration.ca_certificate_pem], { type: "application/x-pem-file" });
    const objectURL = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectURL;
    link.download = "control-plane-ca.crt";
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
    setNotice("CA certificate downloaded. Transfer it to the Linux host using a trusted channel.");
  }

  async function checkServerRegistration() {
    if (!registration) return;
    setBusyAction("registration-check");
    setError("");
    setNotice("");
    try {
      const loadedServers = await loadServers();
      const matchedServer = loadedServers.find(item => item.name === registration.server_name) || null;
      setRegistrationStatus(matchedServer);
      if (matchedServer?.status === "online") {
        setRegistration(current => current ? { ...current, registration_token: "" } : current);
        setNotice("Agent is connected. The one-time token has been cleared from this screen.");
      } else if (matchedServer) {
        setNotice("The server registered, but its Agent has not connected yet. Check the endpoint and host service, then refresh again.");
      } else {
        setNotice("The server has not registered yet. Run the installer on the Linux host, then check again.");
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not check server registration");
    } finally {
      setBusyAction("");
    }
  }

  async function waitForJob(serverID: string, jobID: string): Promise<Job> {
    for (let attempt = 0; attempt < 90; attempt += 1) {
      const response = await apiRequest<Envelope<Job[]>>(token, `/jobs?server_id=${encodeURIComponent(serverID)}`);
      const job = (response.data || []).find(item => item.id === jobID);
      if (job?.status === "succeeded") return job;
      if (job?.status === "failed") throw new Error(job.error || "The Agent reported that the operation failed");
      await new Promise(resolve => window.setTimeout(resolve, 1000));
    }
    throw new Error("The operation is still running; check job history for its status");
  }

  async function refreshServiceInventory() {
    if (!selectedServerID) return;
    setBusyAction("service-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/services`);
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadServices(selectedServerID), loadJobs(selectedServerID)]);
      setNotice("Service inventory refreshed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not refresh services");
    } finally {
      setBusyAction("");
    }
  }

  async function runServiceAction(action: "start" | "stop" | "restart" | "enable" | "disable", serviceName: string) {
    if (!selectedServerID) return;
    setBusyAction(`${action}:${serviceName}`);
    setError("");
    setNotice("");
    try {
      const query = new URLSearchParams({ name: serviceName });
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/services/${action}?${query}`, { method: "POST" });
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadServices(selectedServerID), loadJobs(selectedServerID)]);
      setNotice(`${serviceName}: ${action} completed.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : `Could not ${action} service`);
      await loadJobs(selectedServerID).catch(() => undefined);
    } finally {
      setBusyAction("");
    }
  }

  async function refreshContainerInventory() {
    if (!selectedServerID) return;
    setBusyAction("container-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/containers`);
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadContainers(selectedServerID), loadJobs(selectedServerID)]);
      setNotice("Container inventory refreshed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not refresh containers");
    } finally {
      setBusyAction("");
    }
  }

  async function refreshProcessInventory() {
    if (!selectedServerID) return;
    setBusyAction("process-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/processes`);
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadProcesses(selectedServerID), loadJobs(selectedServerID)]);
      setNotice("Process inventory refreshed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not refresh processes");
    } finally {
      setBusyAction("");
    }
  }

  async function refreshListeningPorts() {
    if (!selectedServerID) return;
    setBusyAction("ports-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/ports`);
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadListeningPorts(selectedServerID), loadJobs(selectedServerID)]);
      setNotice("Listening port inventory refreshed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not refresh listening ports");
    } finally {
      setBusyAction("");
    }
  }

  async function refreshFirewallInventory() {
    if (!selectedServerID) return;
    setBusyAction("firewall-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/firewall`);
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadFirewall(selectedServerID), loadJobs(selectedServerID)]);
      setNotice("Firewall inventory refreshed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not refresh firewall inventory");
    } finally {
      setBusyAction("");
    }
  }

  async function fetchContainerLogs() {
    if (!selectedServerID) return;
    const containerID = selectedContainerID || containers[0]?.container_id;
    if (!containerID) return;
    setBusyAction("logs-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(
        token,
        `/servers/${selectedServerID}/containers/${encodeURIComponent(containerID)}/logs`,
      );
      const job = await waitForJob(selectedServerID, queued.job_id);
      const result = job.result as { logs?: unknown } | null;
      if (!result || typeof result.logs !== "string") {
        throw new Error("The Agent returned an invalid container log result");
      }
      setContainerLogs(result.logs);
      await loadJobs(selectedServerID);
      setNotice("Container logs retrieved.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not retrieve container logs");
    } finally {
      setBusyAction("");
    }
  }

  async function fetchServiceLogs() {
    if (!selectedServerID) return;
    const serviceName = services.some(item => item.service_name === selectedServiceName)
      ? selectedServiceName
      : services[0]?.service_name;
    if (!serviceName) return;
    setBusyAction("logs-refresh");
    setError("");
    setNotice("");
    try {
      const queued = await apiRequest<{ job_id: string }>(
        token,
        `/servers/${selectedServerID}/services/${encodeURIComponent(serviceName)}/logs`,
      );
      const job = await waitForJob(selectedServerID, queued.job_id);
      const result = job.result as { logs?: unknown } | null;
      if (!result || typeof result.logs !== "string") {
        throw new Error("The Agent returned an invalid service log result");
      }
      setServiceLogs(result.logs);
      await loadJobs(selectedServerID);
      setNotice(`${serviceName} logs retrieved.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not retrieve service logs");
    } finally {
      setBusyAction("");
    }
  }

  async function saveServerSettings(event: FormEvent) {
    event.preventDefault();
    if (!selectedServerID) return;
    setBusyAction("settings-save");
    setError("");
    setNotice("");
    try {
      const response = await apiRequest<{ id: string; name: string }>(
        token,
        `/servers/${selectedServerID}`,
        { method: "PUT", body: JSON.stringify({ name: serverName }) },
      );
      setServer(current => current ? { ...current, name: response.name } : current);
      setServers(current => current.map(item => item.id === response.id ? { ...item, name: response.name } : item));
      setNotice("Server settings saved.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save server settings");
    } finally {
      setBusyAction("");
    }
  }

  async function runContainerAction(action: "start" | "stop" | "restart", containerID: string) {
    if (!selectedServerID) return;
    setBusyAction(`${action}:${containerID}`);
    setError("");
    setNotice("");
    try {
      const query = new URLSearchParams({ container_id: containerID });
      const queued = await apiRequest<{ job_id: string }>(token, `/servers/${selectedServerID}/containers/${action}?${query}`, { method: "POST" });
      await waitForJob(selectedServerID, queued.job_id);
      await Promise.all([loadContainers(selectedServerID), loadJobs(selectedServerID)]);
      setNotice(`Container ${action} completed.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : `Could not ${action} container`);
      await loadJobs(selectedServerID).catch(() => undefined);
    } finally {
      setBusyAction("");
    }
  }

  if (!token) {
    return (
      <main className="login-shell">
        <section className="login-card">
          <div className="brand"><span className="brand-mark">I</span>InfraPilot</div>
          <p className="subtitle">Infrastructure control plane</p>
          {authMode === "signIn" && <form onSubmit={login}>
            <label>Email<input value={email} onChange={event => setEmail(event.target.value)} type="email" autoComplete="username" required /></label>
            <label>Password<input value={password} onChange={event => setPassword(event.target.value)} type="password" autoComplete="current-password" required /></label>
            <button type="submit" disabled={loading}>{loading ? "Signing in…" : "Sign in"}</button>
            <button className="auth-link" type="button" onClick={() => { setError(""); setAuthMode("forgotPassword"); }}>Forgot password?</button>
          </form>}
          {authMode === "forgotPassword" && <form onSubmit={requestPasswordReset}>
            <label>Email<input value={email} onChange={event => setEmail(event.target.value)} type="email" autoComplete="email" required /></label>
            <button type="submit" disabled={loading}>{loading ? "Sending…" : "Send reset link"}</button>
            <button className="auth-link" type="button" onClick={() => { setError(""); setAuthMode("signIn"); }}>Back to sign in</button>
          </form>}
          {authMode === "resetPassword" && <form onSubmit={confirmPasswordReset}>
            <label>Reset token<input value={resetToken} onChange={event => setResetToken(event.target.value)} autoComplete="one-time-code" required /></label>
            <label>New password<input value={newPassword} onChange={event => setNewPassword(event.target.value)} type="password" autoComplete="new-password" minLength={8} maxLength={72} required /></label>
            <button type="submit" disabled={loading}>{loading ? "Updating…" : "Reset password"}</button>
            <button className="auth-link" type="button" onClick={() => { setError(""); setAuthMode("signIn"); }}>Back to sign in</button>
          </form>}
          {error && <div className="error" role="alert">{error}</div>}
          {notice && <div className="notice" role="status">{notice}</div>}
          <div className="health"><span className={`dot ${health === "healthy" ? "ok" : ""}`} />API: {health}</div>
        </section>
      </main>
    );
  }

  const selected = servers.find(item => item.id === selectedServerID);
  const onlineCount = servers.filter(item => item.status === "online").length;
  const latestMetric = metrics[metrics.length - 1];
  const memoryPercent = latestMetric ? percentage(latestMetric.memory_used, latestMetric.memory_total) : 0;
  const diskPercent = latestMetric ? percentage(latestMetric.disk_used, latestMetric.disk_total) : 0;
  const cpuValues = metrics.map(item => item.cpu_usage);
  const memoryValues = metrics.map(item => percentage(item.memory_used, item.memory_total));
  const diskValues = metrics.map(item => percentage(item.disk_used, item.disk_total));
  const metricsRangeMilliseconds: Record<MetricsTimeRange, number | null> = {
    "15m": 15 * 60 * 1000,
    "1h": 60 * 60 * 1000,
    "6h": 6 * 60 * 60 * 1000,
    "24h": 24 * 60 * 60 * 1000,
    all: null,
    custom: null,
  };
  const rangeMilliseconds = metricsRangeMilliseconds[metricsTimeRange];
  const metricsCutoff = rangeMilliseconds === null ? null : Date.now() - rangeMilliseconds;
  const filteredMetrics = metrics.filter(item => {
    if (metricsTimeRange === "custom") {
      const collectedAt = new Date(item.collected_at);
      if (Number.isNaN(collectedAt.getTime())) return false;
      const localDate = `${collectedAt.getFullYear()}-${String(collectedAt.getMonth() + 1).padStart(2, "0")}-${String(collectedAt.getDate()).padStart(2, "0")}`;
      return (!metricsStartDate || localDate >= metricsStartDate) &&
        (!metricsEndDate || localDate <= metricsEndDate);
    }
    return metricsCutoff === null || Date.parse(item.collected_at) >= metricsCutoff;
  });
  const invalidMetricsDateRange = metricsTimeRange === "custom" && !!metricsStartDate && !!metricsEndDate &&
    metricsStartDate > metricsEndDate;
  const filteredCPUValues = filteredMetrics.map(item => item.cpu_usage);
  const filteredMemoryValues = filteredMetrics.map(item => percentage(item.memory_used, item.memory_total));
  const filteredDiskValues = filteredMetrics.map(item => percentage(item.disk_used, item.disk_total));
  const validAgentVersion = /^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$/.test(agentVersion.trim());
  const installerDownloadCommand = validAgentVersion
    ? `curl -fsSL https://raw.githubusercontent.com/infrapilot/infrapilot/${agentVersion.trim()}/scripts/install-agent.sh -o /tmp/install-agent.sh && chmod 700 /tmp/install-agent.sh`
    : "Enter a published version tag to generate the installer download command.";
  const validAgentEndpoint = isAgentEndpointValid(agentEndpoint.trim());
  const installCommand = registration && validAgentVersion && validAgentEndpoint
    ? `sudo bash /tmp/install-agent.sh \\\n  --version ${shellQuote(agentVersion.trim())} \\\n  --server-url ${shellQuote(agentEndpoint.trim())} \\\n  --server-name ${shellQuote(registration.server_name)} \\\n  --server-ca-file /tmp/control-plane-ca.crt`
    : "";
  const registrationExpired = registration !== null && Date.parse(registration.expires_at) <= Date.now();
  const serviceStatuses = [...new Set(services.map(item => item.service_status.split("/")[0].toLowerCase() || "unknown"))].sort();
  const filteredServices = services.filter(item => {
    const matchesName = item.service_name.toLowerCase().includes(serviceNameFilter.trim().toLowerCase());
    const status = item.service_status.split("/")[0].toLowerCase() || "unknown";
    return matchesName && (!serviceStatusFilter || status === serviceStatusFilter);
  });

  function selectServer(serverID: string) {
    setSelectedServerID(serverID);
    setWorkspaceView("overview");
    setTab("overview");
    setError("");
    setNotice("");
  }

  function statusBadge(status: string) {
    return <span className={`badge ${status.toLowerCase()}`}>{status}</span>;
  }

  return (
    <main className="app-shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">I</span>InfraPilot</div>
        <p className="nav-label">WORKSPACE</p>
        <nav aria-label="Main navigation">
          <button className={!selectedServerID && workspaceView === "overview" ? "nav-item active" : "nav-item"} onClick={() => { setSelectedServerID(""); setWorkspaceView("overview"); setError(""); }}>
            <span className="nav-icon">⌂</span>Overview
          </button>
          <button className={selectedServerID ? "nav-item active" : "nav-item"} onClick={() => { setSelectedServerID(""); setWorkspaceView("overview"); setError(""); }}>
            <span className="nav-icon">▣</span>Servers <span className="nav-count">{servers.length}</span>
          </button>
          <button className={!selectedServerID && workspaceView === "deployments" ? "nav-item active" : "nav-item"} onClick={() => { setSelectedServerID(""); setWorkspaceView("deployments"); setError(""); }}>
            <span className="nav-icon">↻</span>Deployments
          </button>
          <button className={!selectedServerID && workspaceView === "sessions" ? "nav-item active" : "nav-item"} onClick={() => { setSelectedServerID(""); setWorkspaceView("sessions"); setError(""); }}>
            <span className="nav-icon">◷</span>Sessions
          </button>
          <button className={!selectedServerID && workspaceView === "monitoring" ? "nav-item active" : "nav-item"} onClick={() => { setSelectedServerID(""); setWorkspaceView("monitoring"); setError(""); }}>
            <span className="nav-icon">◉</span>Monitoring
          </button>
        </nav>
        <div className="sidebar-bottom">
          <div className="api-indicator"><span className={`dot ${health === "healthy" ? "ok" : ""}`} />API {health}</div>
          <button className="logout" onClick={logout}>Sign out</button>
        </div>
      </aside>

      <section className="content">
        <header className="topbar">
          <div>
            <p className="eyebrow">INFRASTRUCTURE / {selectedServerID ? "SERVERS" : workspaceView.toUpperCase()}</p>
            <h1>{selectedServerID ? (server?.name || selected?.name || "Server detail") : workspaceView === "deployments" ? "Deployments" : workspaceView === "sessions" ? "Sessions" : workspaceView === "monitoring" ? "Monitoring" : "Overview"}</h1>
          </div>
          <div className="topbar-actions">
            {selectedServerID && <button className="button secondary" onClick={() => { setSelectedServerID(""); setTab("overview"); }}>All servers</button>}
            {!selectedServerID && workspaceView === "overview" && <button className="button secondary" onClick={() => loadServers().catch(reason => setError(reason.message))}>Refresh</button>}
            <div className="health-pill"><span className={`dot ${health === "healthy" ? "ok" : ""}`} />{health}</div>
          </div>
        </header>

        {error && <div className="alert error-alert" role="alert">{error}<button onClick={() => setError("")} aria-label="Dismiss error">×</button></div>}
        {notice && <div className="alert notice-alert" role="status">{notice}<button onClick={() => setNotice("")} aria-label="Dismiss notice">×</button></div>}

        {!selectedServerID ? (
          workspaceView === "monitoring" ? (
            <MonitoringView token={token} onError={setError} />
          ) : workspaceView === "deployments" ? (
            <DeploymentsView token={token} servers={servers} onError={setError} />
          ) : workspaceView === "sessions" ? (
            <section className="panel session-panel">
              <div className="panel-heading">
                <div><h2>Signed-in sessions</h2><p>Revoke sessions you no longer recognize.</p></div>
                <button className="button secondary" onClick={revokeAllSessions}>Revoke all and sign out</button>
              </div>
              <div className="session-list">
                {sessions.map(session => (
                  <article className="session-card" key={session.id}>
                    <div>
                      <strong>{session.current ? "Current session" : "Session"}</strong>
                      <p>{session.user_agent || "Unknown device"} · {session.ip_address || "Unknown address"}</p>
                      <small>Last active {new Date(session.last_seen_at).toLocaleString()} · Expires {new Date(session.expires_at).toLocaleString()}</small>
                    </div>
                    {!session.current && <button className="button secondary" onClick={() => void revokeSession(session.id)}>Revoke</button>}
                  </article>
                ))}
                {!sessions.length && <div className="empty-state compact">No active sessions found.</div>}
              </div>
            </section>
          ) : <>
            <div className="welcome-row">
              <div><h2>{servers.length ? "Your infrastructure at a glance" : "Welcome to InfraPilot"}</h2><p>Monitor and operate your registered servers from one place.</p></div>
              <div className="welcome-actions">
                <button className="button primary" onClick={openServerSetup}>{registration ? registrationStatus?.status === "online" ? "Add another server" : "Continue server setup" : "Add server"}</button>
                <button className="button secondary" onClick={() => loadServers().catch(reason => setError(reason.message))}>Refresh servers</button>
              </div>
            </div>
            {showServerSetup && (
              <section className="panel server-setup-panel">
                <div className="panel-title">
                  <div><h2>Register a server and install its Agent</h2><p>A guided setup for a Linux host with systemd. Keep this page open until the Agent connects.</p></div>
                  <button className="button secondary small" onClick={() => setShowServerSetup(false)}>Hide setup</button>
                </div>
                <nav className="server-setup-stepper" aria-label="Server setup steps">
                  {([
                    [1, "Server details"],
                    [2, "Prepare host"],
                    [3, "Install Agent"],
                    [4, "Verify connection"],
                  ] as const).map(([step, label]) => (
                    <button key={step} type="button" aria-current={registrationStep === step ? "step" : undefined}
                      className={`server-setup-step${registrationStep === step ? " active" : ""}${registration && step < registrationStep ? " complete" : ""}`}
                      disabled={step > 1 && !registration}
                      onClick={() => setRegistrationStep(step)}>
                      <span>{registration && step < registrationStep ? "✓" : step}</span>{label}
                    </button>
                  ))}
                </nav>
                <div className="server-setup-content">
                  {registrationStep === 1 && !registration && (
                    <>
                      <div className="server-setup-intro">
                        <h3>1. Name the server</h3>
                        <p>Use the same name to identify the host in InfraPilot. The one-time registration token is created in the next step and expires after 15 minutes.</p>
                        <ul>
                          <li>Target host: Linux 64-bit with systemd (amd64 or arm64).</li>
                          <li>Agent connects outbound to the Control Plane over HTTPS on port 8443.</li>
                        </ul>
                      </div>
                      <form className="server-registration-form" onSubmit={createServerRegistration}>
                        <label>Server name
                          <input aria-label="New server name" autoComplete="off" value={registrationName}
                            onChange={event => setRegistrationName(event.target.value)} maxLength={150}
                            pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,149}" placeholder="e.g. production-vps-01" required />
                        </label>
                        <button className="button primary" type="submit" disabled={busyAction === "server-registration"}>
                          {busyAction === "server-registration" ? "Creating token…" : "Create one-time token"}
                        </button>
                      </form>
                    </>
                  )}
                  {registrationStep === 1 && registration && (
                    <div className="server-setup-intro">
                      <h3>Server registration is ready</h3>
                      <p><strong>{registration.server_name}</strong> has a one-time token. Continue to prepare the Linux host.</p>
                      <button className="button primary" onClick={() => setRegistrationStep(2)}>Continue setup</button>
                    </div>
                  )}
                  {registrationStep === 2 && registration && (
                    <>
                      <div className="server-setup-intro">
                        <h3>2. Prepare the Linux host</h3>
                        <p>Make sure the host can reach the Agent endpoint below, then download the installer and CA certificate. Transfer the CA file to the host as <code>/tmp/control-plane-ca.crt</code>.</p>
                      </div>
                      <label>Agent endpoint
                        <input aria-label="Agent endpoint" type="url" value={agentEndpoint}
                          onChange={event => setAgentEndpoint(event.target.value)} />
                      </label>
                      {isLoopbackEndpoint(agentEndpoint) && (
                        <div className="deployment-callout warning"><strong>This endpoint is only reachable from the Control Plane host.</strong>
                          <span>Set AGENT_PUBLIC_URL and AGENT_SERVER_NAMES to a hostname or IP reachable from the managed host, recreate the API so its TLS certificate includes that name, then use that endpoint here. Do not use localhost for a remote server.</span>
                        </div>
                      )}
                      {!validAgentEndpoint && <div className="deployment-callout warning"><strong>Enter a valid HTTPS origin.</strong><span>The installer accepts an HTTPS address without a URL path, query or credentials.</span></div>}
                      <label>Published Agent version
                        <input aria-label="Agent version" value={agentVersion} onChange={event => setAgentVersion(event.target.value)}
                          placeholder="v1.2.3" pattern="v[0-9]+\\.[0-9]+\\.[0-9]+([.-][A-Za-z0-9.-]+)?" />
                      </label>
                      <div className="server-setup-command">
                        <div><strong>Download the matching installer on the Linux host</strong><p>Requires curl and access to the InfraPilot GitHub repository. The script is fetched from the selected release tag.</p></div>
                        <pre>{installerDownloadCommand}</pre>
                        <button className="button secondary small" disabled={!validAgentVersion}
                          onClick={() => void copyToClipboard(installerDownloadCommand, "Installer download command copied.")}>Copy command</button>
                      </div>
                      <div className="server-setup-actions">
                        <button className="button secondary" onClick={downloadRegistrationCA}>Download CA certificate</button>
                        <button className="button primary" onClick={() => setRegistrationStep(3)}>Continue to installation</button>
                      </div>
                    </>
                  )}
                  {registrationStep === 3 && registration && (
                    <>
                      <div className="server-setup-intro">
                        <h3>3. Install and register the Agent</h3>
                        <p>Install Agent <strong>{agentVersion}</strong> with the command below. The installer prompts for the one-time token without echoing it; paste the token below at that prompt. Do not put it in the command or shell history.</p>
                      </div>
                      <div className="registration-secret">
                        <div><strong>One-time registration token</strong><small>Expires {new Date(registration.expires_at).toLocaleString()} · use once</small></div>
                        {registration.registration_token ? (
                          <>
                            <code>{registration.registration_token}</code>
                            <button className="button secondary small" disabled={registrationExpired} onClick={() => void copyToClipboard(registration.registration_token, "One-time token copied. Paste it only into the installer's hidden prompt.")}>Copy token</button>
                          </>
                        ) : <span className="muted">Token cleared after successful connection.</span>}
                      </div>
                      {registrationExpired && (
                        <div className="deployment-callout warning"><strong>This token has expired.</strong>
                          <span>Create a fresh one-time token before installing the Agent.</span>
                          <button className="button secondary small" onClick={() => { setRegistration(null); setRegistrationStatus(null); setRegistrationName(registration.server_name); setRegistrationStep(1); }}>Create a fresh token</button>
                        </div>
                      )}
                      <p className="muted">For source-built installs or VirtualBox NAT, see the <a href="https://github.com/infrapilot/infrapilot/blob/main/docs/guides/server-onboarding.md" target="_blank" rel="noreferrer">server onboarding guide</a>.</p>
                      <div className="server-setup-command">
                        <strong>Run on the Linux host</strong>
                        <pre>{installCommand || "Enter a published version tag and a valid HTTPS endpoint to generate the command."}</pre>
                        <button className="button secondary small" disabled={!installCommand || registrationExpired || !registration.registration_token}
                          onClick={() => void copyToClipboard(installCommand, "Agent installation command copied.")}>Copy install command</button>
                      </div>
                      <div className="server-setup-actions">
                        <button className="button secondary" onClick={() => setRegistrationStep(2)}>Back</button>
                        <button className="button primary" disabled={!installCommand || registrationExpired || !registration.registration_token}
                          onClick={() => setRegistrationStep(4)}>I ran the installer</button>
                      </div>
                    </>
                  )}
                  {registrationStep === 4 && registration && (
                    <>
                      <div className="server-setup-intro">
                        <h3>4. Verify the connection</h3>
                        <p>After installation, the Agent registers with the Control Plane and starts sending heartbeats. This may take a short time.</p>
                      </div>
                      {registrationStatus?.status === "online" ? (
                        <div className="deployment-callout"><strong>Agent connected</strong><span>{registrationStatus.name} is online{registrationStatus.last_seen_at ? ` · last seen ${new Date(registrationStatus.last_seen_at).toLocaleString()}` : ""}.</span>
                          <button className="button primary" onClick={() => { setShowServerSetup(false); selectServer(registrationStatus.id); }}>Open server</button>
                        </div>
                      ) : registrationStatus ? (
                        <div className="deployment-callout warning"><strong>Server registered; Agent is not online yet.</strong>
                          <span>Current status: {registrationStatus.status}. Check that the Agent service is running and can reach {agentEndpoint}.</span>
                        </div>
                      ) : (
                        <div className="deployment-callout"><strong>Waiting for Agent registration</strong><span>Refresh after running the installer. If it fails, check the service and network using the onboarding guide.</span></div>
                      )}
                      <div className="server-setup-actions">
                        <button className="button secondary" onClick={() => setRegistrationStep(3)}>Back to install steps</button>
                        <button className="button primary" disabled={busyAction === "registration-check"} onClick={() => void checkServerRegistration()}>
                          {busyAction === "registration-check" ? "Checking…" : "Check connection"}
                        </button>
                        {registrationStatus?.status === "online" && <button className="button secondary" onClick={openServerSetup}>Add another server</button>}
                      </div>
                    </>
                  )}
                </div>
              </section>
            )}
            <div className="summary-grid">
              <article className="summary-card"><span className="summary-icon blue">▣</span><div><p>Total servers</p><strong>{servers.length}</strong></div><small>registered</small></article>
              <article className="summary-card"><span className="summary-icon green">●</span><div><p>Online</p><strong>{onlineCount}</strong></div><small>connected agents</small></article>
              <article className="summary-card"><span className="summary-icon amber">◷</span><div><p>Offline / pending</p><strong>{servers.length - onlineCount}</strong></div><small>need attention</small></article>
            </div>
            <section className="panel">
              <div className="panel-title"><div><h2>Servers</h2><p>Server inventory and agent connectivity</p></div>
                <div className="panel-title-actions"><span className="muted">{servers.length} total</span><button className="button secondary small" onClick={openServerSetup}>Add server</button></div>
              </div>
              {servers.length === 0 ? (
                <div className="empty-state"><span className="empty-icon">▣</span><strong>No servers registered yet</strong><p>Follow the guided steps to register a Linux host and install its Agent.</p><button className="button primary" onClick={openServerSetup}>Register a server</button></div>
              ) : (
                <div className="table-wrap"><table><thead><tr><th>SERVER</th><th>HOSTNAME</th><th>OPERATING SYSTEM</th><th>AGENT</th><th>LAST SEEN</th><th>STATUS</th><th /></tr></thead>
                  <tbody>{servers.map(item => <tr key={item.id}>
                    <td><button className="text-link server-name" onClick={() => selectServer(item.id)}>{item.name}</button><span className="sub-cell">{item.id.slice(0, 8)}</span></td>
                    <td>{item.hostname || "—"}</td><td>{item.os || "—"}</td><td>{item.status === "online" ? "Connected" : "—"}</td>
                    <td>{item.last_seen_at ? new Date(item.last_seen_at).toLocaleString() : "Never"}</td>
                    <td>{statusBadge(item.status)}</td><td><button className="icon-button" onClick={() => selectServer(item.id)} aria-label={`View ${item.name}`}>→</button></td>
                  </tr>)}</tbody>
                </table></div>
              )}
            </section>
          </>
        ) : (
          <>
            <div className="server-summary">
              <div className="server-avatar">{(server?.name || selected?.name || "S").slice(0, 1).toUpperCase()}</div>
              <div className="server-summary-copy">
                <div className="server-heading"><h2>{server?.name || selected?.name || "Loading server…"}</h2>{statusBadge(server?.status || selected?.status || "unknown")}</div>
                <p>{server?.hostname || selected?.hostname || "Hostname unavailable"}{server?.os?.name ? ` · ${server.os.name} ${server.os.version}` : ""}</p>
                <small>Agent {server?.agent_version || "—"} · Last seen {server?.last_seen_at ? new Date(server.last_seen_at).toLocaleString() : "never"}</small>
              </div>
              <div className="server-id">ID <code>{selectedServerID}</code></div>
            </div>

            <div className="tabs" role="tablist" aria-label="Server sections">
              {(["overview", "metrics", "network", "services", "processes", "ports", "containers", "firewall", "logs", "settings", "jobs"] as Tab[]).map(item => (
                <button key={item} role="tab" aria-selected={tab === item} className={tab === item ? "tab active" : "tab"} onClick={() => { setTab(item); setError(""); setNotice(""); }}>
                  {item === "jobs" ? "Job history" : item[0].toUpperCase() + item.slice(1)}
                </button>
              ))}
            </div>

            {tab === "overview" && (
              <>
                <div className="summary-grid detail-metrics">
                  <article className="summary-card"><span className="summary-icon blue">⌁</span><div><p>CPU usage</p><strong>{latestMetric ? `${latestMetric.cpu_usage.toFixed(1)}%` : "—"}</strong></div><small>latest sample</small></article>
                  <article className="summary-card"><span className="summary-icon violet">▤</span><div><p>Memory</p><strong>{latestMetric ? `${memoryPercent.toFixed(1)}%` : "—"}</strong></div>                  <small>{latestMetric ? `${formatBytes(latestMetric.memory_used)} of ${formatBytes(latestMetric.memory_total)}` : "no samples"}</small></article>
                  <article className="summary-card"><span className="summary-icon amber">◫</span><div><p>Disk</p><strong>{latestMetric ? `${diskPercent.toFixed(1)}%` : "—"}</strong></div>                  <small>{latestMetric ? `${formatBytes(latestMetric.disk_used)} of ${formatBytes(latestMetric.disk_total)}` : "no samples"}</small></article>
                </div>
                <div className="panel">
                  <div className="panel-title"><div><h2>Resource trends</h2><p>Recent Agent metrics</p></div><button className="button secondary small" onClick={() => setTab("metrics")}>View metrics</button></div>
                  <div className="chart-grid">
                    <MetricChart title="CPU" values={cpuValues} color="#64a9ff" />
                    <MetricChart title="Memory" values={memoryValues} color="#a78bfa" />
                    <MetricChart title="Disk" values={diskValues} color="#f4b85e" />
                  </div>
                </div>
              </>
            )}

            {tab === "metrics" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Metrics</h2><p>Latest 500 samples · refreshes every 15 seconds</p></div><span className="muted">Showing {filteredMetrics.length} of {metrics.length} samples</span></div>
                <div className="metrics-filters">
                  <label>Time range
                    <select aria-label="Metrics time range" value={metricsTimeRange} onChange={event => setMetricsTimeRange(event.target.value as MetricsTimeRange)}>
                      <option value="15m">Last 15 minutes</option>
                      <option value="1h">Last hour</option>
                      <option value="6h">Last 6 hours</option>
                      <option value="24h">Last 24 hours</option>
                      <option value="all">All loaded samples</option>
                      <option value="custom">Custom dates</option>
                    </select>
                  </label>
                  <label>Metric type
                    <select aria-label="Metric type" value={metricsCategory} onChange={event => setMetricsCategory(event.target.value as MetricsCategory)}>
                      <option value="all">All metrics</option>
                      <option value="cpu">CPU</option>
                      <option value="memory">Memory</option>
                      <option value="disk">Disk</option>
                      <option value="network">Network</option>
                    </select>
                  </label>
                </div>
                {metricsTimeRange === "custom" && (
                  <div className="metrics-date-filters">
                    <label>From date
                      <input aria-label="Metrics from date" type="date" value={metricsStartDate}
                        max={metricsEndDate || undefined} onChange={event => setMetricsStartDate(event.target.value)} />
                    </label>
                    <label>To date
                      <input aria-label="Metrics to date" type="date" value={metricsEndDate}
                        min={metricsStartDate || undefined} onChange={event => setMetricsEndDate(event.target.value)} />
                    </label>
                    <p>Dates use your local timezone. Leave either field empty to keep that side of the range open.</p>
                  </div>
                )}
                {invalidMetricsDateRange && <div className="empty-state compact">The start date must be on or before the end date.</div>}
                {metricsCategory !== "network" && (
                  <div className="chart-grid">
                    {(metricsCategory === "all" || metricsCategory === "cpu") && <MetricChart title="CPU usage" values={filteredCPUValues} color="#64a9ff" />}
                    {(metricsCategory === "all" || metricsCategory === "memory") && <MetricChart title="Memory used" values={filteredMemoryValues} color="#a78bfa" />}
                    {(metricsCategory === "all" || metricsCategory === "disk") && <MetricChart title="Disk used" values={filteredDiskValues} color="#f4b85e" />}
                  </div>
                )}
                {!invalidMetricsDateRange && <div className="table-wrap"><table><thead><tr>
                  <th>COLLECTED</th>
                  {(metricsCategory === "all" || metricsCategory === "cpu") && <th>CPU</th>}
                  {(metricsCategory === "all" || metricsCategory === "memory") && <th>MEMORY</th>}
                  {(metricsCategory === "all" || metricsCategory === "disk") && <th>DISK</th>}
                  {(metricsCategory === "all" || metricsCategory === "network") && <><th>NETWORK RX</th><th>NETWORK TX</th></>}
                </tr></thead>
                  <tbody>{[...filteredMetrics].reverse().map((item, index) => <tr key={`${item.collected_at}-${index}`}>
                    <td>{new Date(item.collected_at).toLocaleString()}</td>
                    {(metricsCategory === "all" || metricsCategory === "cpu") && <td>{item.cpu_usage.toFixed(1)}%</td>}
                    {(metricsCategory === "all" || metricsCategory === "memory") && <td>{formatBytes(item.memory_used)} / {formatBytes(item.memory_total)}</td>}
                    {(metricsCategory === "all" || metricsCategory === "disk") && <td>{formatBytes(item.disk_used)} / {formatBytes(item.disk_total)}</td>}
                    {(metricsCategory === "all" || metricsCategory === "network") && <><td>{formatBytes(item.network_rx)}</td><td>{formatBytes(item.network_tx)}</td></>}
                  </tr>)}</tbody></table>
                  {filteredMetrics.length === 0 && <div className="empty-state compact">{metrics.length === 0 ? "No metric samples have been received." : "No samples are available in this time range."}</div>}
                </div>}
              </section>
            )}

            {tab === "network" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Network</h2><p>Cumulative RX/TX byte counters from Agent metrics; not rates or per-interface data.</p></div><span className="muted">{metrics.length} samples</span></div>
                <div className="table-wrap"><table><thead><tr><th>COLLECTED</th><th>NETWORK RX · CUMULATIVE</th><th>NETWORK TX · CUMULATIVE</th></tr></thead>
                  <tbody>{[...metrics].reverse().map((item, index) => <tr key={`${item.collected_at}-${index}`}>
                    <td>{new Date(item.collected_at).toLocaleString()}</td><td>{formatBytes(item.network_rx)}</td><td>{formatBytes(item.network_tx)}</td>
                  </tr>)}</tbody>
                </table>{metrics.length === 0 && <div className="empty-state compact">No network metric samples have been received.</div>}</div>
              </section>
            )}

            {tab === "services" && (
              <section className="panel">
                <div className="panel-title"><div><h2>System services</h2><p>Allowlisted systemd service operations</p></div>
                  <button className="button secondary small" disabled={!!busyAction} onClick={refreshServiceInventory}>{busyAction === "service-refresh" ? "Refreshing…" : "Refresh inventory"}</button></div>
                {services.length === 0 ? <div className="empty-state compact">No service inventory yet. Refresh to request it from the Agent.</div> : (
                  <>
                    <div className="form-row">
                      <label>Filter by name<input aria-label="Filter services by name" value={serviceNameFilter} onChange={event => setServiceNameFilter(event.target.value)} placeholder="e.g. nginx" /></label>
                      <label>Filter by status<select aria-label="Filter services by status" value={serviceStatusFilter} onChange={event => setServiceStatusFilter(event.target.value)}>
                        <option value="">All statuses</option>
                        {serviceStatuses.map(status => <option key={status} value={status}>{status}</option>)}
                      </select></label>
                    </div>
                    <div className="table-wrap"><table><thead><tr><th>SERVICE</th><th>STATE</th><th>ENABLED</th><th>UPDATED</th><th>ACTIONS</th></tr></thead>
                    <tbody>{filteredServices.map(item => <tr key={item.service_name}>
                      <td><strong>{item.service_name}</strong></td><td>{item.service_status || "unknown"}</td><td>{item.enabled ? "Enabled" : "Disabled"}</td>
                      <td>{new Date(item.updated_at).toLocaleString()}</td><td><div className="action-group">
                        {(["start", "stop", "restart", "enable", "disable"] as const).map(action => <button key={action} className="button table-action" disabled={!!busyAction} onClick={() => runServiceAction(action, item.service_name)}>{busyAction === `${action}:${item.service_name}` ? "…" : action}</button>)}
                      </div></td>
                    </tr>)}</tbody></table></div>
                    {filteredServices.length === 0 && <div className="empty-state compact">No services match the selected filters.</div>}
                  </>
                )}
              </section>
            )}

            {tab === "containers" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Docker containers</h2><p>Container inventory and allowlisted actions</p></div>
                  <button className="button secondary small" disabled={!!busyAction} onClick={refreshContainerInventory}>{busyAction === "container-refresh" ? "Refreshing…" : "Refresh inventory"}</button></div>
                {containers.length === 0 ? <div className="empty-state compact">No container inventory yet. Refresh to request it from the Agent.</div> : (
                  <div className="table-wrap"><table><thead><tr><th>CONTAINER</th><th>IMAGE</th><th>STATE</th><th>STATUS</th><th>ACTIONS</th></tr></thead>
                    <tbody>{containers.map(item => <tr key={item.container_id}>
                      <td><strong>{item.names.join(", ") || item.container_id.slice(0, 12)}</strong><span className="sub-cell">{item.container_id.slice(0, 12)}</span></td>
                      <td>{item.image}</td><td>{statusBadge(item.state || "unknown")}</td><td>{item.status || "—"}</td><td><div className="action-group">
                        {(["start", "stop", "restart"] as const).map(action => <button key={action} className="button table-action" disabled={!!busyAction} onClick={() => runContainerAction(action, item.container_id)}>{busyAction === `${action}:${item.container_id}` ? "…" : action}</button>)}
                      </div></td>
                    </tr>)}</tbody></table></div>
                )}
              </section>
            )}

            {tab === "processes" && (
              <section className="panel">
                <div className="panel-title"><div><h2>System processes</h2><p>Read-only process snapshot · up to 500 entries</p></div>
                  <button className="button secondary small" disabled={!!busyAction} onClick={refreshProcessInventory}>{busyAction === "process-refresh" ? "Refreshing…" : "Refresh inventory"}</button></div>
                {processesTruncated && <div className="alert notice-alert">Snapshot is limited to 500 processes.</div>}
                {processes.length === 0 ? <div className="empty-state compact">No process inventory yet. Refresh to request it from the Agent.</div> : (
                  <div className="table-wrap"><table><thead><tr><th>PID</th><th>PROCESS</th><th>STATUS</th></tr></thead>
                    <tbody>{processes.map(item => <tr key={item.pid}><td>{item.pid}</td><td><strong>{item.name}</strong></td><td>{item.status || "unknown"}</td></tr>)}</tbody>
                  </table></div>
                )}
              </section>
            )}

            {tab === "ports" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Listening ports</h2><p>Read-only TCP listeners and bound UDP ports · up to 1,000 entries</p></div>
                  <button className="button secondary small" disabled={!!busyAction} onClick={refreshListeningPorts}>{busyAction === "ports-refresh" ? "Refreshing…" : "Refresh inventory"}</button></div>
                {portsTruncated && <div className="alert notice-alert">Snapshot is limited to 1,000 listening ports.</div>}
                {listeningPorts.length === 0 ? <div className="empty-state compact">No listening port inventory yet. Refresh to request it from the Agent.</div> : (
                  <div className="table-wrap"><table><thead><tr><th>PROTOCOL</th><th>ADDRESS</th><th>PORT</th><th>PID</th></tr></thead>
                    <tbody>{listeningPorts.map(item => <tr key={`${item.protocol}-${item.address}-${item.port}-${item.pid}`}>
                      <td>{item.protocol.toUpperCase()}</td><td>{item.address}</td><td>{item.port}</td><td>{item.pid || "—"}</td>
                    </tr>)}</tbody>
                  </table></div>
                )}
              </section>
            )}

            {tab === "firewall" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Firewall inventory</h2><p>Read-only UFW/firewalld status and rules · up to 200 rules per provider</p></div>
                  <button className="button secondary small" disabled={!!busyAction} onClick={refreshFirewallInventory}>{busyAction === "firewall-refresh" ? "Refreshing…" : "Refresh inventory"}</button></div>
                {!firewall || firewall.status === "unknown" ? (
                  <div className="empty-state compact">Firewall inventory has not been collected yet. Refresh to request it from the Agent.</div>
                ) : (
                  <>
                    <div className="panel-title"><div><strong>Status: {firewall.status}</strong><p>{firewall.collected_at ? `Collected ${new Date(firewall.collected_at).toLocaleString()}` : "No collection timestamp"}</p></div></div>
                    {firewall.status === "unavailable" && <div className="empty-state compact">No supported firewall manager (UFW or firewalld) was found.</div>}
                    {firewall.status === "unsupported" && <div className="empty-state compact">Firewall inventory is unsupported on this operating system.</div>}
                    {firewall.truncated && <div className="alert notice-alert">Firewall rules are limited to 200 entries per provider.</div>}
                    {firewall.providers.map(provider => (
                      <div key={provider.name} className="table-wrap">
                        <div className="panel-title"><div><h3>{provider.name}</h3><p>Status: {provider.status}</p></div></div>
                        {provider.truncated && <div className="alert notice-alert">This provider has more than 200 rules; additional rules are omitted.</div>}
                        {provider.rules.length === 0 ? <div className="empty-state compact">No firewall rules were reported.</div> : (
                          <table><thead><tr><th>RULE</th></tr></thead>
                            <tbody>{provider.rules.map((rule, index) => <tr key={`${provider.name}-${index}`}><td>{rule.detail}</td></tr>)}</tbody>
                          </table>
                        )}
                      </div>
                    ))}
                  </>
                )}
              </section>
            )}

            {tab === "logs" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Server logs</h2><p>Recent logs are bounded to 200 lines and 64 KiB.</p></div></div>
                <div className="form-row">
                  <label>Log source<select aria-label="Log source" value={logSource} onChange={event => { setLogSource(event.target.value === "service" ? "service" : "container"); setContainerLogs(""); setServiceLogs(""); }}>
                    <option value="container">Docker container</option>
                    <option value="service">System service</option>
                  </select></label>
                  {logSource === "container" && containers.length > 0 ? (
                    <label>Container
                      <select value={selectedContainerID || containers[0]?.container_id || ""} onChange={event => { setSelectedContainerID(event.target.value); setContainerLogs(""); }}>
                        {containers.map(item => <option key={item.container_id} value={item.container_id}>{item.names.join(", ") || item.container_id.slice(0, 12)}</option>)}
                      </select>
                    </label>
                  ) : logSource === "service" && services.length > 0 ? (
                    <label>System service
                      <select aria-label="System service" value={services.some(item => item.service_name === selectedServiceName) ? selectedServiceName : services[0]?.service_name || ""} onChange={event => { setSelectedServiceName(event.target.value); setServiceLogs(""); }}>
                        {services.map(item => <option key={item.service_name} value={item.service_name}>{item.service_name}</option>)}
                      </select>
                    </label>
                  ) : null}
                  {((logSource === "container" && containers.length > 0) || (logSource === "service" && services.length > 0)) && (
                    <button className="button secondary small" disabled={!!busyAction} onClick={logSource === "container" ? fetchContainerLogs : fetchServiceLogs}>{busyAction === "logs-refresh" ? "Loading…" : "Fetch logs"}</button>
                  )}
                </div>
                {logSource === "container" && containers.length === 0 ? <div className="empty-state compact">No container inventory is available. Refresh Containers first.</div> :
                  logSource === "service" && services.length === 0 ? (
                    <div className="empty-state compact">No service inventory is available. <button className="button secondary small" disabled={!!busyAction} onClick={refreshServiceInventory}>{busyAction === "service-refresh" ? "Refreshing…" : "Refresh services"}</button></div>
                  ) : logSource === "container" ? (
                    containerLogs ? <pre className="job-result log-output">{containerLogs}</pre> : <div className="empty-state compact">Select a container and fetch its recent logs.</div>
                  ) : serviceLogs ? <pre className="job-result log-output">{serviceLogs}</pre> : <div className="empty-state compact">Select a system service and fetch its recent logs.</div>}
              </section>
            )}

            {tab === "settings" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Server settings</h2><p>Update the display name and review Agent metadata.</p></div></div>
                <form className="settings-form" onSubmit={saveServerSettings}>
                  <label>Server name<input value={serverName} onChange={event => setServerName(event.target.value)} maxLength={150} required /></label>
                  <button className="button primary" type="submit" disabled={!!busyAction}>{busyAction === "settings-save" ? "Saving…" : "Save settings"}</button>
                </form>
                <div className="table-wrap"><table><tbody>
                  <tr><th>Hostname</th><td>{server?.hostname || "—"}</td></tr>
                  <tr><th>Operating system</th><td>{server?.os?.name ? `${server.os.name} ${server.os.version} · ${server.os.architecture}` : "—"}</td></tr>
                  <tr><th>Agent version</th><td>{server?.agent_version || "—"}</td></tr>
                  <tr><th>Connection status</th><td>{server?.status || "unknown"}</td></tr>
                  <tr><th>Last seen</th><td>{server?.last_seen_at ? new Date(server.last_seen_at).toLocaleString() : "Never"}</td></tr>
                </tbody></table></div>
              </section>
            )}

            {tab === "jobs" && (
              <section className="panel">
                <div className="panel-title"><div><h2>Job execution history</h2><p>Agent operations for this server</p></div><button className="button secondary small" onClick={() => loadJobs(selectedServerID).catch(reason => setError(reason.message))}>Refresh</button></div>
                {jobs.length === 0 ? <div className="empty-state compact">No jobs have been run for this server.</div> : (
                  <div className="table-wrap"><table><thead><tr><th>TYPE</th><th>STATUS</th><th>CREATED</th><th>RESULT / ERROR</th></tr></thead>
                    <tbody>{jobs.map(job => <tr key={job.id}>
                      <td><strong>{job.type}</strong><span className="sub-cell">{job.id}</span></td><td>{statusBadge(job.status)}</td><td>{new Date(job.created_at).toLocaleString()}</td>
                      <td>{job.error ? <span className="job-error">{job.error}</span> : <details><summary>View result</summary><pre className="job-result">{JSON.stringify(job.result, null, 2)}</pre></details>}</td>
                    </tr>)}</tbody></table></div>
                )}
              </section>
            )}
          </>
        )}
      </section>
    </main>
  );
}
