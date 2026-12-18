"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import type { Account, Assessment, FindingRow, ProviderInfo } from "@/lib/types";
import { Bars, Card, Empty, ErrorBox, Loading, PageHead, Pill, Sev, Stat, useLoad } from "@/components/ui";
import { PermissionTemplate } from "@/components/template";
import { SEVERITIES, title, when } from "@/lib/format";
import { qs } from "@/lib/api";

// One page per major provider. Coverage labels come from the provider plugin
// itself, so a planned module is shown as planned, never as working.
export default function ProviderPage() {
  const { id } = useParams<{ id: string }>();
  const info = useLoad<ProviderInfo>(`/api/providers/${id}`);
  const accounts = useLoad<Account[]>(`/api/accounts${qs({ provider: id })}`);
  const findings = useLoad<{ total: number; items: FindingRow[] }>(`/api/findings${qs({ provider: id, status: "active", limit: 500 })}`);
  const runs = useLoad<Assessment[]>(`/api/assessments${qs({ provider: id, limit: 10 })}`);
  const [showTpl, setShowTpl] = useState(false);
  const tpl = useLoad<{ template: Record<string, unknown> }>(showTpl ? `/api/providers/${id}/permissions` : null);

  if (info.loading && !info.data) return <Loading />;
  if (!info.data) return <ErrorBox msg={info.error || "Unknown provider."} />;
  const p = info.data;
  const sev: Record<string, number> = {};
  for (const f of findings.data?.items ?? []) sev[f.severity] = (sev[f.severity] ?? 0) + 1;
  const byCat: Record<string, number> = {};
  for (const f of findings.data?.items ?? []) byCat[f.category || "other"] = (byCat[f.category || "other"] ?? 0) + 1;

  return (
    <>
      <PageHead title={`${p.name} Security`} sub={p.summary} actions={<Link className="btn primary" href={`/assess${qs({ provider: p.id })}`}>Assess {p.name}</Link>} />
      <div className="stats">
        <Stat label="Connected accounts" value={(accounts.data ?? []).filter((a) => a.status === "verified").length} />
        <Stat label="Open findings" value={findings.data?.total ?? 0} />
        <Stat label="Critical" value={sev.critical ?? 0} tone="t-critical" />
        <Stat label="High" value={sev.high ?? 0} tone="t-high" />
      </div>
      <div className="grid2">
        <Card title="Open findings by severity">
          <Bars rows={SEVERITIES.map((s) => ({ label: title(s), value: sev[s] ?? 0, tone: `t-${s}` }))} />
        </Card>
        <Card title="Open findings by area">
          {Object.keys(byCat).length ? <Bars rows={Object.entries(byCat).map(([k, v]) => ({ label: title(k), value: v }))} /> : <Empty>No open findings.</Empty>}
        </Card>
      </div>
      <Card title="Coverage">
        <table className="tbl">
          <tbody>
            {p.modules.map((m) => (
              <tr key={m.id}>
                <td>{m.name}</td>
                <td>
                  <Pill tone={m.status === "implemented" ? "ok" : "dim"}>{m.status === "implemented" ? "Implemented" : "Planned"}</Pill>
                  {m.opt_in && <Pill tone="warn">Opt-in</Pill>}
                </td>
                <td className="small muted">{m.description}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="small muted">
          Implemented modules are tested against mocked {p.name} APIs. See the status matrix in the documentation for what
          still needs validation against a live account.
        </p>
      </Card>
      <div className="grid2">
        <Card title="Highest-risk open findings" actions={<Link href={`/findings${qs({ provider: p.id })}`}>All</Link>}>
          {findings.data?.items.length ? (
            <table className="tbl">
              <tbody>
                {findings.data.items.slice(0, 8).map((f) => (
                  <tr key={f.id}>
                    <td>
                      <Sev s={f.severity} />
                    </td>
                    <td>
                      <Link href={`/findings/${f.id}`}>{f.title}</Link>
                      <div className="small mono muted">{f.resource_id}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty>No open findings for {p.name}.</Empty>
          )}
        </Card>
        <Card title="Recent runs">
          {runs.data?.length ? (
            <table className="tbl">
              <tbody>
                {runs.data.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <Link href={`/history/${r.id}`}>{r.modules.map(title).join(", ")}</Link>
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
            <Empty>No runs yet.</Empty>
          )}
        </Card>
      </div>
      <Card title="Least-privilege identity" actions={<button className="btn ghost" onClick={() => setShowTpl(!showTpl)}>{showTpl ? "Hide" : "Show"} template</button>}>
        <p className="small">
          Sign-in methods:{" "}
          {p.auth_methods.map((m) => (
            <Pill key={m.id} tone={m.available ? "" : "dim"}>
              {m.label}
              {m.short_lived ? " (short-lived)" : ""}
            </Pill>
          ))}
        </p>
        {showTpl && tpl.data && <PermissionTemplate t={tpl.data.template} />}
      </Card>
    </>
  );
}
