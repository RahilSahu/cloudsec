"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { qs } from "@/lib/api";
import type { FindingRow } from "@/lib/types";
import { Card, Empty, ErrorBox, Loading, PageHead, Pill, Sev, Status, useLoad } from "@/components/ui";
import { SEVERITIES, STATUSES, day, title } from "@/lib/format";

const PAGE = 50;

function Findings() {
  const params = useSearchParams();
  const [status, setStatus] = useState(params.get("status") || "active");
  const [severity, setSeverity] = useState(params.get("severity") || "");
  const [provider, setProvider] = useState(params.get("provider") || "");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const { data, error, loading } = useLoad<{ total: number; items: FindingRow[] }>(
    `/api/findings${qs({ status, severity, provider, q, offset, limit: PAGE })}`,
  );

  return (
    <>
      <PageHead title="Findings" sub="Deduplicated across runs. Each finding keeps its history from first seen to fixed." />
      <Card>
        <div className="row wrap">
          <select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
            <option value="active">Active (open, acknowledged, in progress, reopened, retest)</option>
            <option value="">All statuses</option>
            {STATUSES.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </select>
          <select aria-label="Severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setOffset(0); }}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {title(s)}
              </option>
            ))}
          </select>
          <input aria-label="Provider" placeholder="Provider (aws, azure, gcp, oci, external…)" value={provider} onChange={(e) => { setProvider(e.target.value.trim()); setOffset(0); }} />
          <input className="grow" aria-label="Search" placeholder="Search title, resource or CVF reference" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
        </div>
      </Card>
      <ErrorBox msg={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : data?.items.length ? (
          <>
            <table className="tbl">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Provider</th>
                  <th>Validation</th>
                  <th>Status</th>
                  <th>Owner / due</th>
                  <th className="num">Risk</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <Sev s={f.severity} />
                    </td>
                    <td>
                      <Link href={`/findings/${f.id}`}>{f.title}</Link>
                      <div className="small muted">
                        <span className="mono">{f.ref}</span> · <span className="mono">{f.resource_id}</span>
                        {f.occurrences > 1 ? ` · seen in ${f.occurrences} runs` : ""}
                      </div>
                    </td>
                    <td>
                      <Pill>{f.provider}</Pill>
                    </td>
                    <td>
                      <Pill tone={f.validation === "confirmed" ? "bad" : "dim"}>{title(f.validation)}</Pill>
                    </td>
                    <td>
                      <Status s={f.status} />
                    </td>
                    <td className="small">
                      {f.owner || "—"}
                      <div className="muted">{day(f.due_date)}</div>
                    </td>
                    <td className="num">{f.risk_score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="row between">
              <span className="small muted">
                {offset + 1}–{offset + data.items.length} of {data.total}
              </span>
              <span className="row">
                <button className="btn ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                  Previous
                </button>
                <button className="btn ghost" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>
                  Next
                </button>
              </span>
            </div>
          </>
        ) : (
          <Empty>No findings match these filters.</Empty>
        )}
      </Card>
    </>
  );
}

export default function FindingsPage() {
  return (
    <Suspense>
      <Findings />
    </Suspense>
  );
}
