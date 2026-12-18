"use client";

import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { canWrite, useMe } from "@/components/shell";
import { Card, ErrorBox, Json, Loading, PageHead, Pill, Sev, Status, useLoad } from "@/components/ui";
import { STATUSES, day, title, when } from "@/lib/format";

type History = { id: string; ts: string; actor: string; event: string; from_status: string; to_status: string; note: string; assessment_id: string | null };
type Finding = {
  id: string;
  ref: string;
  title: string;
  check_id: string;
  category: string;
  provider: string;
  account_ref: string;
  resource_id: string;
  resource_type: string;
  region: string;
  severity: string;
  validation: string;
  cvss_vector: string | null;
  cvss_score: number | null;
  cwe: string | null;
  description: string;
  technical_details: string;
  impact: string;
  reproduction: string;
  evidence: unknown;
  affected_config: unknown;
  remediation: string;
  references: string[];
  risk_score: number;
  status: string;
  first_seen: string;
  last_seen: string;
  occurrences: number;
  fixed_at: string | null;
  owner: string | null;
  due_date: string | null;
  history: History[];
};
type Explain = { what: string; why_it_matters: string; how_we_know: string; fix: string };

const NEEDS_NOTE = ["accepted_risk", "false_positive"];

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>();
  const me = useMe();
  const { data: f, error, loading, reload } = useLoad<Finding>(`/api/findings/${id}`);
  const ex = useLoad<Explain>(`/api/analysis/findings/${id}/explain`);
  const [status, setStatus] = useState("");
  const [note, setNote] = useState("");
  const [owner, setOwner] = useState("");
  const [due, setDue] = useState("");
  const [comment, setComment] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!f) return;
    setStatus(f.status);
    setOwner(f.owner ?? "");
    setDue(f.due_date ? f.due_date.slice(0, 10) : "");
  }, [f]);

  if (loading && !f) return <Loading />;
  if (!f) return <ErrorBox msg={error || "Finding not found."} />;

  async function save() {
    setErr("");
    try {
      const body: Record<string, unknown> = { note };
      if (status !== f!.status) body.status = status;
      if ((owner || null) !== (f!.owner || null)) body.owner = owner || null;
      const cur = f!.due_date ? f!.due_date.slice(0, 10) : "";
      if (due !== cur) body.due_date = due ? new Date(`${due}T00:00:00Z`).toISOString() : null;
      await api(`/api/findings/${f!.id}`, "PATCH", body);
      setNote("");
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  async function addComment() {
    setErr("");
    try {
      await api(`/api/findings/${f!.id}/comments`, "POST", { note: comment });
      setComment("");
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  const noteMissing = NEEDS_NOTE.includes(status) && status !== f.status && note.trim().length < 5;

  return (
    <>
      <PageHead
        title={f.title}
        sub={
          <>
            <span className="mono">{f.ref}</span> · {f.check_id} · {title(f.category)}
          </>
        }
        actions={
          <>
            <Sev s={f.severity} /> <Status s={f.status} />
          </>
        }
      />
      <ErrorBox msg={err} />
      <div className="grid2">
        <Card title="Affected resource">
          <table className="tbl small">
            <tbody>
              <tr><th>Provider</th><td>{f.provider}</td></tr>
              <tr><th>Account / host</th><td className="mono">{f.account_ref}</td></tr>
              <tr><th>Resource</th><td className="mono wrap">{f.resource_id}</td></tr>
              <tr><th>Type</th><td>{f.resource_type}</td></tr>
              <tr><th>Region</th><td>{f.region || "—"}</td></tr>
              <tr><th>Validation</th><td><Pill tone={f.validation === "confirmed" ? "bad" : "dim"}>{title(f.validation)}</Pill></td></tr>
              <tr><th>CVSS</th><td>{f.cvss_score != null ? `${f.cvss_score} ${f.cvss_vector ?? ""}` : "Not scored"}</td></tr>
              <tr><th>CWE</th><td>{f.cwe || "—"}</td></tr>
              <tr><th>Risk score</th><td>{f.risk_score}</td></tr>
              <tr><th>First / last seen</th><td>{when(f.first_seen)} / {when(f.last_seen)} ({f.occurrences} runs)</td></tr>
            </tbody>
          </table>
        </Card>
        <Card title="Remediation tracking">
          {canWrite(me) ? (
            <div className="stack">
              <label>
                Status
                <select value={status} onChange={(e) => setStatus(e.target.value)}>
                  {STATUSES.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Owner
                <input value={owner} maxLength={200} onChange={(e) => setOwner(e.target.value)} />
              </label>
              <label>
                Due date
                <input type="date" value={due} onChange={(e) => setDue(e.target.value)} />
              </label>
              <label>
                Note {NEEDS_NOTE.includes(status) ? "(required: why is this accepted or not a real issue?)" : "(optional)"}
                <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
              </label>
              <button className="btn primary" disabled={noteMissing} onClick={save}>
                Save
              </button>
              <p className="small muted">
                Fixed findings are reopened automatically if a later scan observes them again. Setting “Fixed” here is your
                claim; the next scan confirms it.
              </p>
            </div>
          ) : (
            <p className="small">
              Owner: {f.owner || "—"} · due {day(f.due_date)}
            </p>
          )}
        </Card>
      </div>
      <Card title="Explanation">
        {ex.data ? (
          <div className="stack">
            <p>{ex.data.what}</p>
            {ex.data.why_it_matters && (
              <p>
                <strong>Why it matters:</strong> {ex.data.why_it_matters}
              </p>
            )}
            <p className="small muted">{ex.data.how_we_know}</p>
          </div>
        ) : (
          <p>{f.description}</p>
        )}
        {f.technical_details && <p className="small">{f.technical_details}</p>}
      </Card>
      <Card title="Remediation">
        <p className="pre">{f.remediation}</p>
        {f.references?.length > 0 && (
          <ul className="small">
            {f.references.map((r) => (
              <li key={r} className="wrap">{r}</li>
            ))}
          </ul>
        )}
      </Card>
      <div className="grid2">
        <Card title="Evidence (redacted, as collected by the scanner)">
          <Json value={f.evidence} />
          {f.reproduction && (
            <>
              <h4>How to reproduce (read-only)</h4>
              <pre className="json">{f.reproduction}</pre>
            </>
          )}
        </Card>
        <Card title="Affected configuration">
          <Json value={f.affected_config} />
        </Card>
      </div>
      <Card title="History">
        <table className="tbl small">
          <tbody>
            {f.history.map((h) => (
              <tr key={h.id}>
                <td className="muted">{when(h.ts)}</td>
                <td>{title(h.event)}</td>
                <td>{h.from_status || h.to_status ? `${h.from_status ? title(h.from_status) : "—"} → ${h.to_status ? title(h.to_status) : "—"}` : ""}</td>
                <td className="wrap">{h.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {canWrite(me) && (
          <div className="row">
            <input className="grow" placeholder="Add a comment" value={comment} maxLength={4000} onChange={(e) => setComment(e.target.value)} />
            <button className="btn" disabled={!comment.trim()} onClick={addComment}>
              Comment
            </button>
          </div>
        )}
      </Card>
    </>
  );
}
