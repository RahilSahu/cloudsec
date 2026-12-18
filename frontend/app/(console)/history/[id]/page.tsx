"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { qs } from "@/lib/api";
import type { Assessment, Scope } from "@/lib/types";
import { Bars, Card, Empty, ErrorBox, Loading, PageHead, useLoad } from "@/components/ui";
import { RunProgress } from "@/components/progress";
import { SEVERITIES, day, title } from "@/lib/format";

type Detail = Assessment & { coverage: Record<string, number>; findings_by_severity: Record<string, number> };
type Check = { id: number; check_id: string; resource_id: string; outcome: string; message: string };

export default function RunDetail() {
  const { id } = useParams<{ id: string }>();
  const { data: a, error, loading } = useLoad<Detail>(`/api/assessments/${id}`, 5000);
  const scope = useLoad<Scope>(a ? `/api/scopes/${a.scope_id}` : null);
  const [outcome, setOutcome] = useState("error");
  const checks = useLoad<Check[]>(`/api/assessments/${id}/coverage${qs({ outcome })}`);

  if (loading && !a) return <Loading />;
  if (!a) return <ErrorBox msg={error || "Run not found."} />;
  return (
    <>
      <PageHead title={`${a.provider} run`} sub={a.kind === "external" ? ((a.options?.hosts as string[]) ?? []).join(", ") : a.modules.map(title).join(", ")} actions={<Link className="btn" href={`/findings${qs({ status: "" })}`}>Findings</Link>} />
      <Card>
        <RunProgress id={a.id} />
      </Card>
      <div className="grid2">
        <Card title="Checks evaluated">
          {Object.keys(a.coverage).length ? <Bars rows={Object.entries(a.coverage).map(([k, v]) => ({ label: title(k), value: v }))} /> : <Empty>No checks recorded.</Empty>}
          <p className="small muted">
            “Error” and “skipped” checks were not evaluated (for example, permission denied). They never count as passed and
            never close an earlier finding.
          </p>
        </Card>
        <Card title="Findings last seen in this run">
          <Bars rows={SEVERITIES.map((s) => ({ label: title(s), value: a.findings_by_severity[s] ?? 0, tone: `t-${s}` }))} />
        </Card>
      </div>
      {scope.data && (
        <Card title="Authorisation">
          <p>
            <strong>{scope.data.name}</strong> · valid until {day(scope.data.expires_at)} · {scope.data.active ? "active" : "not active"}
          </p>
          <p className="small pre">{scope.data.attestation}</p>
        </Card>
      )}
      <Card
        title="Check results"
        actions={
          <select aria-label="Outcome" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            {["error", "skipped", "pass", ""].map((o) => (
              <option key={o} value={o}>
                {o ? title(o) : "All"}
              </option>
            ))}
          </select>
        }
      >
        {checks.data?.length ? (
          <table className="tbl small">
            <tbody>
              {checks.data.slice(0, 500).map((c) => (
                <tr key={c.id}>
                  <td className="mono">{c.check_id}</td>
                  <td className="mono wrap">{c.resource_id}</td>
                  <td>{title(c.outcome)}</td>
                  <td className="wrap">{c.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No checks with this outcome.</Empty>
        )}
      </Card>
    </>
  );
}
