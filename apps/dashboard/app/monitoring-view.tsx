"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";

const API = process.env.NEXT_PUBLIC_API_URL || "/api/v1";

type Envelope<T> = { data: T };
type Server = { id: string; name: string };
type Application = { id: string; name: string };
type Environment = { id: string; name: string };
type Deployment = { id: string; environment_id: string; created_at: string };
type Monitor = {
  id: string;
  name: string;
  type: "http" | "tcp" | "dns";
  target: string;
  status: string;
  interval_seconds: number;
  timeout_seconds: number;
  retries: number;
  failure_threshold: number;
  enabled: boolean;
  last_checked_at: string | null;
};
type MonitorCheck = { status: string; latency_ms: number; response_status: number | null; error: string | null; checked_at: string };
type Incident = { id: string; title: string; summary: string; severity: string; status: string; opened_at: string; assigned_to: string | null };
type IncidentEvent = { actor_id: string | null; type: string; note: string; created_at: string };
type IncidentDetail = Incident & { timeline: IncidentEvent[] };
type Member = { id: string; email: string; name: string; status: string };
type MaintenanceWindow = { id: string; name: string; starts_at: string; ends_at: string };
type NotificationChannel = { id: string; name: string; type: string; enabled: boolean };
type StatusPage = { id: string; name: string; slug: string; description: string; published: boolean };
type LogStream = { stream: Record<string, string>; values: [string, string][] };
type LogsResult = { data?: { result?: LogStream[] } };

async function request<T>(token: string, path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const response = await fetch(`${API}${path}`, { ...options, headers, credentials: "same-origin" });
  const body: unknown = response.status === 204 ? undefined : await response.json();
  if (!response.ok) {
    const message = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string"
      ? body.error
      : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return body as T;
}

export default function MonitoringView({ token, onError }: { token: string; onError: (message: string) => void }) {
  const [section, setSection] = useState<"monitors" | "logs" | "incidents" | "operations">("monitors");
  const [servers, setServers] = useState<Server[]>([]);
  const [applications, setApplications] = useState<Application[]>([]);
  const [applicationID, setApplicationID] = useState("");
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [environmentID, setEnvironmentID] = useState("");
  const [deployments, setDeployments] = useState<Deployment[]>([]);
  const [deploymentID, setDeploymentID] = useState("");
  const [monitors, setMonitors] = useState<Monitor[]>([]);
  const [historyMonitorID, setHistoryMonitorID] = useState("");
  const [monitorHistory, setMonitorHistory] = useState<MonitorCheck[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentDetails, setIncidentDetails] = useState<Record<string, IncidentDetail>>({});
  const [expandedIncidentID, setExpandedIncidentID] = useState("");
  const [members, setMembers] = useState<Member[]>([]);
  const [windows, setWindows] = useState<MaintenanceWindow[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [pages, setPages] = useState<StatusPage[]>([]);
  const [logs, setLogs] = useState<string[]>([]);
  const [monitorName, setMonitorName] = useState("");
  const [monitorType, setMonitorType] = useState<Monitor["type"]>("http");
  const [monitorTarget, setMonitorTarget] = useState("");
  const [monitorRetries, setMonitorRetries] = useState("1");
  const [monitorInterval, setMonitorInterval] = useState("60");
  const [monitorTimeout, setMonitorTimeout] = useState("10");
  const [monitorExpectedStatus, setMonitorExpectedStatus] = useState("");
  const [monitorExpectedValue, setMonitorExpectedValue] = useState("");
  const [monitorThreshold, setMonitorThreshold] = useState("2");
  const [serverFilter, setServerFilter] = useState("");
  const [logSource, setLogSource] = useState("");
  const [logLevel, setLogLevel] = useState("");
  const [keyword, setKeyword] = useState("");
  const [logHours, setLogHours] = useState("1");
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [windowName, setWindowName] = useState("");
  const [windowStarts, setWindowStarts] = useState("");
  const [windowEnds, setWindowEnds] = useState("");
  const [channelName, setChannelName] = useState("");
  const [channelType, setChannelType] = useState("webhook");
  const [channelURL, setChannelURL] = useState("");
  const [pageName, setPageName] = useState("");
  const [pageSlug, setPageSlug] = useState("");
  const [pageMonitorID, setPageMonitorID] = useState("");
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async () => {
    const [serverResult, applicationResult, monitorResult, incidentResult, windowResult, channelResult, pageResult, userResult] = await Promise.all([
      request<Envelope<Server[]>>(token, "/servers"),
      request<Envelope<Application[]>>(token, "/applications"),
      request<Envelope<Monitor[]>>(token, "/monitors"),
      request<Envelope<Incident[]>>(token, "/incidents"),
      request<Envelope<MaintenanceWindow[]>>(token, "/maintenance-windows"),
      request<Envelope<NotificationChannel[]>>(token, "/notification-channels"),
      request<Envelope<StatusPage[]>>(token, "/status-pages"),
      request<{ organization_id: string; permissions?: string[] }>(token, "/users/me"),
    ]);
    const memberResult = (userResult.permissions || []).includes("team.read")
      ? await request<Envelope<Member[]>>(token, `/organizations/${userResult.organization_id}/members`)
      : { data: [] as Member[] };
    setServers(serverResult.data || []);
    setApplications(applicationResult.data || []);
    setApplicationID(current => applicationResult.data?.some(item => item.id === current) ? current : "");
    setMonitors(monitorResult.data || []);
    setIncidents(incidentResult.data || []);
    setMembers(memberResult.data || []);
    setWindows(windowResult.data || []);
    setChannels(channelResult.data || []);
    setPages(pageResult.data || []);
    setPageMonitorID(current => monitorResult.data?.some(item => item.id === current)
      ? current
      : monitorResult.data?.[0]?.id || "");
  }, [token]);

  useEffect(() => {
    let active = true;
    if (!applicationID) {
      setEnvironments([]);
      setDeployments([]);
      setEnvironmentID("");
      setDeploymentID("");
      return () => { active = false; };
    }
    setEnvironmentID("");
    setDeploymentID("");
    Promise.all([
      request<Envelope<Environment[]>>(token, `/applications/${applicationID}/environments`),
      request<Envelope<Deployment[]>>(token, `/applications/${applicationID}/deployments`),
    ]).then(([environmentResult, deploymentResult]) => {
      if (!active) return;
      const nextEnvironments = environmentResult.data || [];
      const nextDeployments = deploymentResult.data || [];
      setEnvironments(nextEnvironments);
      setDeployments(nextDeployments);
      setEnvironmentID(current => nextEnvironments.some(item => item.id === current)
        ? current
        : nextEnvironments[0]?.id || "");
      setDeploymentID(current => nextDeployments.some(item => item.id === current)
        ? current
        : nextDeployments[0]?.id || "");
    }).catch(reason => {
      if (active) onError(reason instanceof Error ? reason.message : "Could not load application log filters");
    });
    return () => { active = false; };
  }, [token, applicationID, onError]);

  useEffect(() => {
    let active = true;
    loadData().catch(reason => {
      if (active) onError(reason instanceof Error ? reason.message : "Could not load monitoring data");
    });
    return () => { active = false; };
  }, [loadData, onError]);

  async function submitMonitor(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      await request(token, "/monitors", {
        method: "POST",
        body: JSON.stringify({
          name: monitorName, type: monitorType, target: monitorTarget, retries: Number(monitorRetries),
          interval_seconds: Number(monitorInterval), timeout_seconds: Number(monitorTimeout),
          expected_status: Number(monitorExpectedStatus) || 0, expected_value: monitorExpectedValue,
          failure_threshold: Number(monitorThreshold),
        }),
      });
      setMonitorName("");
      setMonitorTarget("");
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create monitor");
    } finally {
      setBusy(false);
    }
  }

  async function disableMonitor(id: string) {
    try {
      await request(token, `/monitors/${id}`, { method: "DELETE" });
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not disable monitor");
    }
  }

  async function toggleMonitorHistory(id: string) {
    if (historyMonitorID === id) {
      setHistoryMonitorID("");
      return;
    }
    try {
      const result = await request<Envelope<MonitorCheck[]>>(token, `/monitors/${id}/history?limit=100`);
      setMonitorHistory(result.data || []);
      setHistoryMonitorID(id);
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not load monitor history");
    }
  }

  async function searchLogs(event: FormEvent) {
    event.preventDefault();
    const params = new URLSearchParams({ limit: "200" });
    if (serverFilter) params.set("server_id", serverFilter);
    if (applicationID) params.set("application_id", applicationID);
    if (environmentID) params.set("environment_id", environmentID);
    if (deploymentID) params.set("deployment_id", deploymentID);
    if (logSource) params.set("source", logSource);
    if (logLevel) params.set("level", logLevel);
    if (keyword) params.set("keyword", keyword);
    params.set("from", new Date(Date.now() - Number(logHours) * 60 * 60 * 1000).toISOString());
    params.set("to", new Date().toISOString());
    try {
      const result = await request<LogsResult>(token, `/logs?${params}`);
      setLogs((result.data?.result || []).flatMap(stream => stream.values.map(value => value[1])).slice(0, 500));
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not search logs");
    }
  }

  async function updateIncident(id: string, status: "acknowledged" | "resolved") {
    try {
      await request(token, `/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not update incident");
    }
  }

  async function assignIncident(id: string, assignedTo: string) {
    try {
      await request(token, `/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ assigned_to: assignedTo }) });
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not assign incident");
    }
  }

  async function toggleIncidentDetails(id: string) {
    if (expandedIncidentID === id) {
      setExpandedIncidentID("");
      return;
    }
    setExpandedIncidentID(id);
    if (incidentDetails[id]) return;
    try {
      const detail = await request<IncidentDetail>(token, `/incidents/${id}`);
      setIncidentDetails(current => ({ ...current, [id]: detail }));
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not load incident timeline");
    }
  }

  async function addNote(event: FormEvent, id: string) {
    event.preventDefault();
    const note = noteDrafts[id]?.trim();
    if (!note) return;
    try {
      await request(token, `/incidents/${id}/events`, { method: "POST", body: JSON.stringify({ note }) });
      setNoteDrafts(current => ({ ...current, [id]: "" }));
      const detail = await request<IncidentDetail>(token, `/incidents/${id}`);
      setIncidentDetails(current => ({ ...current, [id]: detail }));
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not add incident note");
    }
  }

  async function createMaintenance(event: FormEvent) {
    event.preventDefault();
    try {
      await request(token, "/maintenance-windows", {
        method: "POST",
        body: JSON.stringify({
          name: windowName,
          starts_at: new Date(windowStarts).toISOString(),
          ends_at: new Date(windowEnds).toISOString(),
          monitor_ids: [],
        }),
      });
      setWindowName("");
      setWindowStarts("");
      setWindowEnds("");
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create maintenance window");
    }
  }

  async function deleteMaintenance(id: string) {
    try {
      await request(token, `/maintenance-windows/${id}`, { method: "DELETE" });
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not remove maintenance window");
    }
  }

  async function createChannel(event: FormEvent) {
    event.preventDefault();
    try {
      await request(token, "/notification-channels", {
        method: "POST",
        body: JSON.stringify({ name: channelName, type: channelType, url: channelURL }),
      });
      setChannelName("");
      setChannelURL("");
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not create notification channel");
    }
  }

  async function disableChannel(id: string) {
    try {
      await request(token, `/notification-channels/${id}`, { method: "DELETE" });
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not disable notification channel");
    }
  }

  async function createStatusPage(event: FormEvent) {
    event.preventDefault();
    try {
      await request(token, "/status-pages", {
        method: "POST",
        body: JSON.stringify({
          name: pageName,
          slug: pageSlug,
          published: true,
          monitor_ids: pageMonitorID ? [pageMonitorID] : [],
        }),
      });
      setPageName("");
      setPageSlug("");
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not publish status page");
    }
  }

  async function setStatusPagePublished(page: StatusPage, published: boolean) {
    try {
      await request(token, `/status-pages/${page.id}`, { method: "PATCH", body: JSON.stringify({ published }) });
      await loadData();
    } catch (reason) {
      onError(reason instanceof Error ? reason.message : "Could not update status page");
    }
  }

  return (
    <section className="monitoring-workspace">
      <div className="welcome-row">
        <div><h2>Monitoring &amp; operations</h2><p>Independent checks, centralized logs, incident response and public status.</p></div>
        <button className="button secondary" onClick={() => void loadData().catch(reason => onError(reason.message))}>Refresh</button>
      </div>
      <nav className="tabs" aria-label="Monitoring sections">
        {([
          ["monitors", "Monitors"],
          ["logs", "Logs"],
          ["incidents", "Incidents"],
          ["operations", "Operations"],
        ] as const).map(([key, label]) => (
          <button key={key} className={section === key ? "tab active" : "tab"} onClick={() => setSection(key)}>{label}</button>
        ))}
      </nav>

      {section === "monitors" && <>
        <section className="panel monitoring-panel">
          <div className="panel-title"><div><h2>Add monitor</h2><p>Checks run independently of the managed server Agent; targets must resolve publicly.</p></div></div>
          <form className="monitor-form" onSubmit={submitMonitor}>
            <label>Name<input value={monitorName} onChange={event => setMonitorName(event.target.value)} maxLength={150} required /></label>
            <label>Type<select value={monitorType} onChange={event => setMonitorType(event.target.value as Monitor["type"])}>
              <option value="http">HTTP / HTTPS</option><option value="tcp">TCP</option><option value="dns">DNS</option>
            </select></label>
            <label>Target<input value={monitorTarget} onChange={event => setMonitorTarget(event.target.value)} placeholder={monitorType === "http" ? "https://example.com/health" : monitorType === "tcp" ? "example.com:443" : "example.com"} required /></label>
            <label>Interval (seconds)<input type="number" min="60" max="3600" value={monitorInterval} onChange={event => setMonitorInterval(event.target.value)} /></label>
            <label>Timeout (seconds)<input type="number" min="1" max="30" value={monitorTimeout} onChange={event => setMonitorTimeout(event.target.value)} /></label>
            {monitorType === "http" && <label>Expected status<input type="number" min="100" max="599" value={monitorExpectedStatus} onChange={event => setMonitorExpectedStatus(event.target.value)} placeholder="Any 2xx/3xx" /></label>}
            {monitorType === "dns" && <label>Expected IP (optional)<input value={monitorExpectedValue} onChange={event => setMonitorExpectedValue(event.target.value)} placeholder="203.0.113.10" /></label>}
            <label>Retries<input type="number" min="0" max="5" value={monitorRetries} onChange={event => setMonitorRetries(event.target.value)} /></label>
            <label>Failure threshold<input type="number" min="1" max="5" value={monitorThreshold} onChange={event => setMonitorThreshold(event.target.value)} /></label>
            <button className="button primary" disabled={busy}>Create monitor</button>
          </form>
        </section>
        <section className="panel monitoring-panel">
          <div className="panel-title"><div><h2>Monitors</h2><p>60-second minimum interval; 30-day check history.</p></div><span className="muted">{monitors.length} total</span></div>
          {monitors.length ? <div className="table-wrap"><table>
            <thead><tr><th>MONITOR</th><th>TYPE</th><th>TARGET</th><th>STATUS</th><th>LAST CHECK</th><th></th></tr></thead>
            <tbody>{monitors.map(monitor => <tr key={monitor.id}>
              <td><strong>{monitor.name}</strong><span className="sub-cell">{monitor.interval_seconds}s interval · {monitor.retries} retries</span></td>
              <td>{monitor.type.toUpperCase()}</td><td>{monitor.target}</td>
              <td><span className={`badge ${monitor.status}`}>{monitor.status}</span></td>
              <td>{monitor.last_checked_at ? new Date(monitor.last_checked_at).toLocaleString() : "Waiting for first check"}</td>
              <td><div className="action-group">
                <button className="button secondary small" onClick={() => void toggleMonitorHistory(monitor.id)}>{historyMonitorID === monitor.id ? "Hide history" : "History"}</button>
                {monitor.enabled && <button className="button secondary small" onClick={() => void disableMonitor(monitor.id)}>Disable</button>}
              </div></td>
            </tr>)}</tbody>
          </table></div> : <div className="empty-state compact">No monitors configured.</div>}
          {historyMonitorID && <div className="monitor-history">
            <div className="panel-title"><div><h2>Recent check history</h2><p>{monitorHistory.filter(check => check.status === "up").length} of {monitorHistory.length} checks succeeded</p></div></div>
            <div className="table-wrap"><table>
              <thead><tr><th>TIME</th><th>STATUS</th><th>RESPONSE</th><th>LATENCY</th><th>DETAIL</th></tr></thead>
              <tbody>{monitorHistory.map((check, index) => <tr key={`${check.checked_at}-${index}`}>
                <td>{new Date(check.checked_at).toLocaleString()}</td>
                <td><span className={`badge ${check.status}`}>{check.status}</span></td>
                <td>{check.response_status || "-"}</td><td>{check.latency_ms} ms</td><td>{check.error || "-"}</td>
              </tr>)}</tbody>
            </table></div>
          </div>}
        </section>
      </>}

      {section === "logs" && <section className="panel monitoring-panel">
        <div className="panel-title"><div><h2>Centralized logs</h2><p>Search is tenant-scoped and limited to the last 24 hours per query.</p></div></div>
        <form className="monitor-form" onSubmit={searchLogs}>
          <label>Server<select value={serverFilter} onChange={event => setServerFilter(event.target.value)}>
            <option value="">All organization servers</option>{servers.map(server => <option key={server.id} value={server.id}>{server.name}</option>)}
          </select></label>
          <label>Application<select value={applicationID} onChange={event => setApplicationID(event.target.value)}>
            <option value="">All applications</option>{applications.map(application => <option key={application.id} value={application.id}>{application.name}</option>)}
          </select></label>
          <label>Environment<select value={environmentID} onChange={event => setEnvironmentID(event.target.value)}>
            <option value="">All environments</option>{environments.map(environment => <option key={environment.id} value={environment.id}>{environment.name}</option>)}
          </select></label>
          <label>Deployment<select value={deploymentID} onChange={event => setDeploymentID(event.target.value)}>
            <option value="">All deployments</option>{deployments.map(deployment => <option key={deployment.id} value={deployment.id}>{deployment.id.slice(0, 8)} · {new Date(deployment.created_at).toLocaleString()}</option>)}
          </select></label>
          <label>Source<select value={logSource} onChange={event => setLogSource(event.target.value)}>
            <option value="">All sources</option><option value="agent">Agent</option><option value="systemd">Systemd</option>
            <option value="docker">Container</option>
          </select></label>
          <label>Level<select value={logLevel} onChange={event => setLogLevel(event.target.value)}>
            <option value="">All levels</option><option value="DEBUG">Debug</option><option value="INFO">Info</option>
            <option value="WARN">Warning</option><option value="ERROR">Error</option>
          </select></label>
          <label>Keyword<input value={keyword} onChange={event => setKeyword(event.target.value)} maxLength={200} /></label>
          <label>Time range<select value={logHours} onChange={event => setLogHours(event.target.value)}>
            <option value="1">Last hour</option><option value="6">Last 6 hours</option><option value="24">Last 24 hours</option>
          </select></label>
          <button className="button primary">Search logs</button>
        </form>
        {logs.length ? <pre className="log-output">{logs.join("\n")}</pre> : <div className="empty-state compact">Run a search to view matching log entries.</div>}
      </section>}

      {section === "incidents" && <section className="panel monitoring-panel">
        <div className="panel-title"><div><h2>Incident timeline</h2><p>Monitor failures open incidents after the configured threshold; recovery resolves them automatically.</p></div></div>
        <div className="incident-list">{incidents.map(incident => <article className="incident-card" key={incident.id}>
          <div className="incident-heading"><div><strong>{incident.title}</strong><p>{incident.summary || "No additional details"} · {new Date(incident.opened_at).toLocaleString()}</p></div>
            <span className={`badge ${incident.status}`}>{incident.status}</span></div>
          <label>Assignee<select value={incident.assigned_to || ""} onChange={event => void assignIncident(incident.id, event.target.value)}>
            <option value="">Unassigned</option>{members.filter(member => member.status === "active").map(member =>
              <option key={member.id} value={member.id}>{member.name || member.email}</option>)}
          </select></label>
          {incident.status !== "resolved" && <div className="incident-actions">
            {incident.status === "open" && <button className="button secondary" onClick={() => void updateIncident(incident.id, "acknowledged")}>Acknowledge</button>}
            <button className="button secondary" onClick={() => void updateIncident(incident.id, "resolved")}>Resolve</button>
            <form onSubmit={event => void addNote(event, incident.id)}>
              <input aria-label="Incident note" value={noteDrafts[incident.id] || ""} onChange={event => setNoteDrafts(current => ({ ...current, [incident.id]: event.target.value }))} placeholder="Add a timeline note" maxLength={2000} />
              <button className="button secondary">Add note</button>
            </form>
          </div>}
          <button className="text-link" onClick={() => void toggleIncidentDetails(incident.id)}>
            {expandedIncidentID === incident.id ? "Hide timeline" : "Show timeline"}
          </button>
          {expandedIncidentID === incident.id && <div className="incident-timeline">
            {(incidentDetails[incident.id]?.timeline || []).map((item, index) => <p key={`${item.created_at}-${index}`}>
              <strong>{item.type}</strong> · {item.note || "Status updated"} · {new Date(item.created_at).toLocaleString()}
            </p>)}
            {incidentDetails[incident.id] && !incidentDetails[incident.id].timeline.length && <small>No timeline events.</small>}
          </div>}
        </article>)}
        {!incidents.length && <div className="empty-state compact">No incidents have been recorded.</div>}</div>
      </section>}

      {section === "operations" && <div className="operations-grid">
        <section className="panel monitoring-panel">
          <div className="panel-title"><div><h2>Maintenance windows</h2><p>Active windows suppress new monitor alerts organization-wide.</p></div></div>
          <form className="monitor-form" onSubmit={createMaintenance}>
            <label>Name<input value={windowName} onChange={event => setWindowName(event.target.value)} maxLength={150} required /></label>
            <label>Starts<input type="datetime-local" value={windowStarts} onChange={event => setWindowStarts(event.target.value)} required /></label>
            <label>Ends<input type="datetime-local" value={windowEnds} onChange={event => setWindowEnds(event.target.value)} required /></label>
            <button className="button primary">Schedule window</button>
          </form>
          <div className="operation-list">{windows.map(window => <article className="session-card" key={window.id}>
            <div><strong>{window.name}</strong><p>{new Date(window.starts_at).toLocaleString()} – {new Date(window.ends_at).toLocaleString()}</p></div>
            <button className="button secondary" onClick={() => void deleteMaintenance(window.id)}>Remove</button>
          </article>)}</div>
        </section>
        <section className="panel monitoring-panel">
          <div className="panel-title"><div><h2>Notification channels</h2><p>HTTPS endpoints are encrypted at rest and retried with bounded backoff.</p></div></div>
          <form className="monitor-form" onSubmit={createChannel}>
            <label>Name<input value={channelName} onChange={event => setChannelName(event.target.value)} maxLength={150} required /></label>
            <label>Type<select value={channelType} onChange={event => setChannelType(event.target.value)}>
              <option value="webhook">Webhook</option><option value="slack">Slack</option><option value="teams">Teams</option>
            </select></label>
            <label>HTTPS endpoint<input type="url" value={channelURL} onChange={event => setChannelURL(event.target.value)} placeholder="https://hooks.example.com/..." required /></label>
            <button className="button primary">Add channel</button>
          </form>
          <div className="operation-list">{channels.map(channel => <article className="session-card" key={channel.id}>
            <div><strong>{channel.name}</strong><p>{channel.type} · {channel.enabled ? "enabled" : "disabled"}</p></div>
            {channel.enabled && <button className="button secondary" onClick={() => void disableChannel(channel.id)}>Disable</button>}
          </article>)}</div>
        </section>
        <section className="panel monitoring-panel">
          <div className="panel-title"><div><h2>Public status pages</h2><p>Only published component names and availability are exposed.</p></div></div>
          <form className="monitor-form" onSubmit={createStatusPage}>
            <label>Name<input value={pageName} onChange={event => setPageName(event.target.value)} maxLength={150} required /></label>
            <label>Slug<input value={pageSlug} onChange={event => setPageSlug(event.target.value)} pattern="[a-z0-9][a-z0-9-]*[a-z0-9]|[a-z0-9]" maxLength={80} required /></label>
            <label>Component<select value={pageMonitorID} onChange={event => setPageMonitorID(event.target.value)} required>
              {monitors.filter(monitor => monitor.enabled).map(monitor => <option key={monitor.id} value={monitor.id}>{monitor.name}</option>)}
            </select></label>
            <button className="button primary" disabled={!pageMonitorID}>Publish</button>
          </form>
          <div className="operation-list">{pages.map(page => <article className="session-card" key={page.id}>
            <div><strong>{page.name}</strong><p>{page.published ? "Published" : "Draft"} · <a href={`/status/${page.slug}`} target="_blank" rel="noreferrer">/status/{page.slug}</a></p></div>
            <button className="button secondary" onClick={() => void setStatusPagePublished(page, !page.published)}>{page.published ? "Unpublish" : "Publish"}</button>
          </article>)}</div>
        </section>
      </div>}
    </section>
  );
}
