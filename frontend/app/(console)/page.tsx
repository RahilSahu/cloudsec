"use client";

import Link from "next/link";
import { Bars, Card, Empty, ErrorBox, Loading, PageHead, Sev, Stat, Pill, useLoad } from "@/components/ui";
import { SEVERITIES, title, when } from "@/lib/format";

type Dash = {
  open_by_severity: Record<string, number>;
  open_total: number;
  confirmed_open: number;
  by_provider: Record<string, Record<string, number>>;
  status_counts: Record<string, number>;
  accounts: { id: string; name: string; provider: string; account_ref: string; status: string; open: Record<string, number>; assessed_resources: number; posture_score: number | null }[];
  assets_total: number;
  public_assets: number;
  posture_score: number | null;
  trend: Record<string, { opened: number; fixed: number; reopened: number }>;
  top_risks: { id: string; ref: string; title: string; severity: string; provider: string; resource_id: string; risk_score: number; validation: string }[];
  recent_assessments: { id: string; provider: string; kind: string; status: string; created_at: string; stats: Record<string, number> }[];
  has_data: boolean;
};

function Trend({ trend }: { trend: Dash["trend"] }) {
  const days = Object.keys(trend);
  if (!days.length) return <Empty>No finding changes in the last 30 days.</Empty>;
  const max = Math.max(1, ...days.map((d) => Math.max(trend[d].opened, trend[d].fixed)));
  const w = 600;
  const h = 120;
  const step = days.length > 1 ? w / (days.length - 1) : w;
  const line = (k: "opened" | "fixed") =>
    days.map((d, i) => `${i * step},${h - (trend[d][k] / max) * (h - 10)}`).join(" ");
  return (
    <figure className="trend">
      <svg viewBox={`-4 0 ${w + 8} ${h + 4}`} role="img" aria-label="Findings opened and fixed per day">
        <polyline points={line("opened")} className="ln-open" />
        <polyline points={line("fixed")} className="ln-fixed" />
      </svg>
      <figcaption className="small muted">
        <span className="key k-open" /> opened <span className="key k-fixed" /> fixed · {days[0]} to {days[days.length - 1]}
      </figcaption>
    </figure>
  );
}

export default function Overview() {
  const { data, error, loading } = useLoad<Dash>("/api/dashboard", 30_000);
  if (loading && !data) return <Loading />;
  return (
    <>
      <PageHead title="Overview" sub="Every figure here is counted from stored scan results." />
      <ErrorBox msg={error} />
      {data && !data.has_data && (
        <Card>
          <Empty>
            <p>No assessments have run yet, so there is nothing to show.</p>
            <div className="row center">
              <Link className="btn primary" href="/discovery">
                Discover a target
              </Link>
              <Link className="btn" href="/assess">
                Start an assessment
              </Link>
            </div>
          </Empty>
        </Card>
      )}
      {data && data.has_data && (
        <>
          <div className="stats">
            <Stat label="Posture score" value={data.posture_score ?? "—"} />
            <Stat label="Open findings" value={data.open_total} />
            <Stat label="Critical open" value={data.open_by_severity.critical ?? 0} tone="t-critical" />
            <Stat label="High open" value={data.open_by_severity.high ?? 0} tone="t-high" />
            <Stat label="Confirmed by safe validation" value={data.confirmed_open} />
            <Stat label="Public assets" value={`${data.public_assets} / ${data.assets_total}`} />
          </div>
          <div className="grid2">
            <Card title="Open findings by severity">
              <Bars rows={SEVERITIES.map((s) => ({ label: title(s), value: data.open_by_severity[s] ?? 0, tone: `t-${s}` }))} />
            </Card>
            <Card title="Open findings by provider">
              {Object.keys(data.by_provider).length ? (
                <Bars
                  rows={Object.entries(data.by_provider).map(([p, v]) => ({
                    label: p,
                    value: Object.values(v).reduce((a, b) => a + b, 0),
                  }))}
                />
              ) : (
                <Empty>No open findings.</Empty>
              )}
            </Card>
          </div>
          <Card title="Last 30 days">
            <Trend trend={data.trend} />
          </Card>
          <div className="grid2">
            <Card title="Top risks" actions={<Link href="/findings">All findings</Link>}>
              {data.top_risks.length ? (
                <table className="tbl">
                  <tbody>
                    {data.top_risks.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <Sev s={f.severity} />
                        </td>
                        <td>
                          <Link href={`/findings/${f.id}`}>{f.title}</Link>
                          <div className="small muted mono">{f.resource_id}</div>
                        </td>
                        <td className="num">{f.risk_score}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <Empty>No open findings.</Empty>
              )}
            </Card>
            <Card title="Cloud accounts">
              {data.accounts.length ? (
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Account</th>
                      <th>Resources</th>
                      <th>Score</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.accounts.map((a) => (
                      <tr key={a.id}>
                        <td>
                          {a.name} <Pill>{a.provider}</Pill>
                          <div className="small muted mono">{a.account_ref}</div>
                        </td>
                        <td className="num">{a.assessed_resources}</td>
                        <td className="num">{a.posture_score ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <Empty>No accounts connected.</Empty>
              )}
            </Card>
          </div>
          <Card title="Recent assessments" actions={<Link href="/history">Scan history</Link>}>
            <table className="tbl">
              <tbody>
                {data.recent_assessments.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <Link href={`/history/${a.id}`}>{a.provider}</Link> <span className="muted small">{a.kind}</span>
                    </td>
                    <td>
                      <Pill tone={`st-${a.status}`}>{title(a.status)}</Pill>
                    </td>
                    <td className="muted small">{when(a.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </>
      )}
    </>
  );
}
