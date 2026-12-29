"use client";

import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

const API = process.env.NEXT_PUBLIC_API_URL || "/api/v1";

type StatusPage = {
  name: string;
  description: string;
  status: string;
  components: Array<{ id: string; name: string; status: string; uptime_24h_percent: number | null }>;
};

export default function PublicStatusPage() {
  const { slug } = useParams<{ slug: string }>();
  const [page, setPage] = useState<StatusPage | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    fetch(`${API}/status/${encodeURIComponent(slug)}`)
      .then(async response => {
        const body = await response.json() as StatusPage | { error?: string };
        if (!response.ok) throw new Error("error" in body && body.error ? body.error : "Status page unavailable");
        return body as StatusPage;
      })
      .then(value => { if (active) setPage(value); })
      .catch(reason => {
        if (active) setError(reason instanceof Error ? reason.message : "Status page unavailable");
      });
    return () => { active = false; };
  }, [slug]);

  return (
    <main className="public-status">
      {page ? <>
        <header className="public-status-header">
          <div className="brand"><span className="brand-mark">I</span>InfraPilot Status</div>
          <span className={`badge ${page.status}`}>{page.status}</span>
        </header>
        <section className="public-status-content">
          <p className="eyebrow">SERVICE STATUS</p>
          <h1>{page.name}</h1>
          {page.description && <p className="public-status-description">{page.description}</p>}
          <section className="panel">
            <div className="panel-title"><div><h2>Components</h2><p>Availability over the last 24 hours.</p></div></div>
            <div className="public-status-components">
              {page.components.map(component => <article key={component.id}>
                <div><strong>{component.name}</strong><span className={`badge ${component.status}`}>{component.status}</span></div>
                <small>{component.uptime_24h_percent === null ? "No check history yet" : `${component.uptime_24h_percent.toFixed(2)}% uptime`}</small>
              </article>)}
              {!page.components.length && <div className="empty-state compact">No public components are configured.</div>}
            </div>
          </section>
          <p className="public-status-footer">Status provided by InfraPilot.</p>
        </section>
      </> : error ? <div className="public-status-error" role="alert">{error}</div> : <div className="public-status-error">Loading status...</div>}
    </main>
  );
}
