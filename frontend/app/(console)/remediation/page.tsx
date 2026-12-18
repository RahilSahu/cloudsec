"use client";

import Link from "next/link";
import { qs } from "@/lib/api";
import type { FindingRow } from "@/lib/types";
import { Bars, Card, Empty, ErrorBox, PageHead, Sev, Stat, Status, useLoad } from "@/components/ui";
import { STATUSES, day } from "@/lib/format";

type Dash = { status_counts: Record<string, number> };

export default function Remediation() {
  const dash = useLoad<Dash>("/api/dashboard");
  const active = useLoad<{ total: number; items: FindingRow[] }>(`/api/findings${qs({ status: "active", limit: 500 })}`);
  const retest = useLoad<{ total: number; items: FindingRow[] }>(`/api/findings${qs({ status: "retest_required,reopened", limit: 100 })}`);
  const now = Date.now();
  const items = active.data?.items ?? [];
  const overdue = items.filter((f) => f.due_date && new Date(f.due_date).getTime() < now);
  const unowned = items.filter((f) => !f.owner);
  const byOwner: Record<string, number> = {};
  for (const f of items) byOwner[f.owner || "Unassigned"] = (byOwner[f.owner || "Unassigned"] ?? 0) + 1;
  const sc = dash.data?.status_counts ?? {};

  return (
    <>
      <PageHead title="Remediation Tracking" sub="Who owns each open finding, what is late, and what needs a retest." />
      <ErrorBox msg={dash.error || active.error} />
      <div className="stats">
        <Stat label="Active" value={active.data?.total ?? 0} />
        <Stat label="Overdue" value={overdue.length} tone={overdue.length ? "t-high" : ""} />
        <Stat label="Unassigned" value={unowned.length} />
        <Stat label="Fixed" value={sc.fixed ?? 0} />
        <Stat label="Accepted risk" value={sc.accepted_risk ?? 0} />
      </div>
      <div className="grid2">
        <Card title="All findings by status">
          <Bars rows={STATUSES.map((s) => ({ label: s.label, value: sc[s.id] ?? 0 }))} />
        </Card>
        <Card title="Active findings by owner">
          {Object.keys(byOwner).length ? <Bars rows={Object.entries(byOwner).map(([k, v]) => ({ label: k, value: v }))} /> : <Empty>No active findings.</Empty>}
        </Card>
      </div>
      <Card title="Overdue">
        <List rows={overdue} empty="Nothing is past its due date." />
      </Card>
      <Card title="Retest required or reopened">
        <List rows={retest.data?.items ?? []} empty="Nothing waits on a retest." />
      </Card>
    </>
  );
}

function List({ rows, empty }: { rows: FindingRow[]; empty: string }) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  return (
    <table className="tbl">
      <tbody>
        {rows.map((f) => (
          <tr key={f.id}>
            <td>
              <Sev s={f.severity} />
            </td>
            <td>
              <Link href={`/findings/${f.id}`}>{f.title}</Link>
              <div className="small mono muted">{f.ref}</div>
            </td>
            <td>
              <Status s={f.status} />
            </td>
            <td className="small">
              {f.owner || "Unassigned"}
              <div className="muted">due {day(f.due_date)}</div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
