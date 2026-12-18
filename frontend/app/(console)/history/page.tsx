"use client";

import Link from "next/link";
import { useState } from "react";
import { qs } from "@/lib/api";
import type { Assessment } from "@/lib/types";
import { Card, Empty, ErrorBox, Loading, PageHead, Pill, useLoad } from "@/components/ui";
import { title, when } from "@/lib/format";

function duration(a: Assessment) {
  if (!a.started_at || !a.finished_at) return "—";
  const s = Math.round((new Date(a.finished_at).getTime() - new Date(a.started_at).getTime()) / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

export default function History() {
  const [status, setStatus] = useState("");
  const [provider, setProvider] = useState("");
  const { data, error, loading } = useLoad<Assessment[]>(`/api/assessments${qs({ status, provider, limit: 200 })}`, 10_000);
  return (
    <>
      <PageHead title="Scan History" sub="Every run with its authorisation, modules, outcome and the checks that could not run." />
      <Card>
        <div className="row">
          <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All outcomes</option>
            {["queued", "running", "completed", "completed_with_errors", "failed", "cancelled"].map((s) => (
              <option key={s} value={s}>
                {title(s)}
              </option>
            ))}
          </select>
          <input aria-label="Provider" placeholder="Provider" value={provider} onChange={(e) => setProvider(e.target.value.trim())} />
        </div>
      </Card>
      <ErrorBox msg={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : data?.length ? (
          <table className="tbl">
            <thead>
              <tr>
                <th>Run</th>
                <th>Outcome</th>
                <th>Started</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td>
                    <Link href={`/history/${a.id}`}>
                      <Pill>{a.provider}</Pill> {a.kind === "external" ? ((a.options?.hosts as string[]) ?? []).join(", ") : a.modules.map(title).join(", ")}
                    </Link>
                  </td>
                  <td>
                    <Pill tone={`st-${a.status}`}>{title(a.status)}</Pill>
                  </td>
                  <td className="small muted">{when(a.started_at || a.created_at)}</td>
                  <td className="small">{duration(a)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No runs yet.</Empty>
        )}
      </Card>
    </>
  );
}
