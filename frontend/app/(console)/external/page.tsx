"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { api, qs } from "@/lib/api";
import type { Assessment, FindingRow, Scope } from "@/lib/types";
import { canWrite, useMe } from "@/components/shell";
import { Card, Empty, ErrorBox, PageHead, Pill, Sev, useLoad } from "@/components/ui";
import { RunProgress } from "@/components/progress";
import { day, isoInDays, title, when } from "@/lib/format";

function External() {
  const me = useMe();
  const params = useSearchParams();
  const discoveryId = params.get("discovery") || "";
  const scopes = useLoad<Scope[]>("/api/scopes");
  const runs = useLoad<Assessment[]>(`/api/assessments${qs({ provider: "external", limit: 20 })}`);
  const findings = useLoad<{ total: number; items: FindingRow[] }>(`/api/findings${qs({ provider: "external", status: "active", limit: 100 })}`);
  const [hosts, setHosts] = useState("");
  const [scopeId, setScopeId] = useState("");
  const [active, setActive] = useState(false);
  const [err, setErr] = useState("");
  const [run, setRun] = useState<string>("");
  // new scope form
  const [name, setName] = useState("External attack surface review");
  const [attestation, setAttestation] = useState("");
  const [allowActive, setAllowActive] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [days, setDays] = useState(7);

  useEffect(() => {
    if (!discoveryId) return;
    api<{ result?: { target?: { host?: string } } }>(`/api/discovery/${discoveryId}`)
      .then((d) => d.result?.target?.host && setHosts(d.result.target.host))
      .catch(() => undefined);
  }, [discoveryId]);

  const extScopes = (scopes.data ?? []).filter((s) => s.active && s.providers.includes("external"));
  const hostList = hosts.split(/[\s,]+/).map((h) => h.trim().toLowerCase()).filter(Boolean);
  const chosen = extScopes.find((s) => s.id === scopeId);

  async function recordScope() {
    setErr("");
    try {
      const targets = hostList.map((h) => ({ type: "host", value: h }));
      const s = await api<Scope>("/api/scopes", "POST", {
        name,
        providers: ["external"],
        targets,
        exclusions: [],
        attestation,
        confirm_authorized: confirm,
        expires_at: isoInDays(days),
        discovery_id: discoveryId || null,
        allow_active_external: allowActive,
      });
      scopes.reload();
      setScopeId(s.id);
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  async function start() {
    setErr("");
    try {
      const a = await api<Assessment>("/api/assessments/external", "POST", { scope_id: scopeId, hosts: hostList, active });
      setRun(a.id);
      runs.reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  return (
    <>
      <PageHead
        title="External Attack Surface"
        sub="TLS, security headers, cookies and HTTP redirects from one page load per host. Exposure and CORS probes run only when the authorisation allows them."
      />
      <ErrorBox msg={err} />
      {canWrite(me) && (
        <Card title="Assess hosts">
          <div className="stack">
            <label>
              Hostnames (one per line or comma-separated)
              <textarea rows={3} value={hosts} onChange={(e) => setHosts(e.target.value)} placeholder="www.example.com" />
            </label>
            <label>
              Authorisation
              <select value={scopeId} onChange={(e) => setScopeId(e.target.value)}>
                <option value="">Record a new authorisation…</option>
                {extScopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} · until {day(s.expires_at)}
                    {s.allow_active_external ? " · active checks allowed" : ""}
                  </option>
                ))}
              </select>
            </label>
            {!scopeId && (
              <div className="sub stack">
                <label>
                  Engagement name
                  <input value={name} onChange={(e) => setName(e.target.value)} />
                </label>
                <label>
                  Authorisation statement
                  <textarea rows={3} value={attestation} onChange={(e) => setAttestation(e.target.value)} placeholder="Who authorised testing of these hosts, and under what agreement." />
                </label>
                <label>
                  Valid for
                  <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
                    {[1, 7, 14, 30].map((d) => (
                      <option key={d} value={d}>
                        {d} day{d > 1 ? "s" : ""}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="radio">
                  <input type="checkbox" checked={allowActive} onChange={(e) => setAllowActive(e.target.checked)} />
                  Allow active checks: a CORS origin test and requests for six well-known exposure paths (.git/HEAD, .env and
                  similar). Response bodies are hashed, never stored.
                </label>
                <label className="radio strong">
                  <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />I confirm I am
                  authorised to test every listed host. A shared CDN or hosting provider does not grant that.
                </label>
                <button className="btn" disabled={!confirm || attestation.trim().length < 20 || !hostList.length} onClick={recordScope}>
                  Record authorisation
                </button>
              </div>
            )}
            {chosen && (
              <label className="radio">
                <input type="checkbox" disabled={!chosen.allow_active_external} checked={active && chosen.allow_active_external} onChange={(e) => setActive(e.target.checked)} />
                Run active checks {chosen.allow_active_external ? "" : "(not allowed by this authorisation)"}
              </label>
            )}
            <div className="row">
              <button className="btn primary" disabled={!scopeId || !hostList.length} onClick={start}>
                Start external assessment
              </button>
            </div>
          </div>
        </Card>
      )}
      {run && (
        <Card title="Current run">
          <RunProgress id={run} />
        </Card>
      )}
      <div className="grid2">
        <Card title="Open external findings">
          {findings.data?.items.length ? (
            <table className="tbl">
              <tbody>
                {findings.data.items.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <Sev s={f.severity} />
                    </td>
                    <td>
                      <Link href={`/findings/${f.id}`}>{f.title}</Link>
                      <div className="small mono muted">{f.account_ref}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty>No open external findings.</Empty>
          )}
        </Card>
        <Card title="External runs">
          {runs.data?.length ? (
            <table className="tbl">
              <tbody>
                {runs.data.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <Link href={`/history/${r.id}`}>{((r.options?.hosts as string[]) ?? []).join(", ")}</Link>
                    </td>
                    <td>
                      <Pill tone={`st-${r.status}`}>{title(r.status)}</Pill>
                    </td>
                    <td className="small muted">{when(r.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty>No external runs yet.</Empty>
          )}
        </Card>
      </div>
    </>
  );
}

export default function ExternalPage() {
  return (
    <Suspense>
      <External />
    </Suspense>
  );
}
