"use client";

import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api";
import { canWrite, useMe } from "@/components/shell";
import { Card, Empty, ErrorBox, PageHead, Pill, Sev, useLoad } from "@/components/ui";
import { title } from "@/lib/format";

type Step = { id: string; ref: string; title: string; severity: string; provider: string; resource_id: string; validation: string };
type Path = { rule: string; title: string; severity: string; narrative: string; relationship: string; steps: Step[]; basis: string; websites?: string[] };
type Prio = { id: string; ref: string; title: string; severity: string; provider: string; resource_id: string; priority_score: number; why: string };
type Summary = { enabled: boolean; text: string; note?: string; label?: string; sources?: string[]; removed_unknown_refs?: string[] };

export default function Vulnerabilities() {
  const me = useMe();
  const paths = useLoad<Path[]>("/api/analysis/attack-paths");
  const prio = useLoad<Prio[]>("/api/analysis/priorities?limit=50");
  const [sum, setSum] = useState<Summary | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function summarise() {
    setErr("");
    setBusy(true);
    try {
      setSum(await api<Summary>("/api/analysis/summary", "POST"));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHead
        title="Vulnerability Management"
        sub="Attack paths and priorities are computed by fixed rules from stored findings. Each one lists the findings it is built from."
      />
      <ErrorBox msg={paths.error || prio.error || err} />
      <Card title="Attack paths">
        {paths.data?.length ? (
          paths.data.map((p) => (
            <div key={p.rule + p.steps.map((s) => s.id).join()} className="prov">
              <div className="row between">
                <strong>{p.title}</strong>
                <span className="row">
                  <Sev s={p.severity} />
                  <Pill>{p.rule}</Pill>
                </span>
              </div>
              <p>{p.narrative}</p>
              <ol className="chain">
                {p.steps.map((s) => (
                  <li key={s.id}>
                    <Link href={`/findings/${s.id}`}>
                      <span className="mono">{s.ref}</span> {s.title}
                    </Link>{" "}
                    <span className="small muted mono">{s.resource_id}</span> <Pill tone={s.validation === "confirmed" ? "bad" : "dim"}>{title(s.validation)}</Pill>
                  </li>
                ))}
              </ol>
              {p.websites && <p className="small">Websites that load from this storage: {p.websites.join(", ")}</p>}
              <p className="small muted">{p.basis}</p>
            </div>
          ))
        ) : (
          <Empty>No attack path rule matches the current open findings.</Empty>
        )}
      </Card>
      <Card title="Fix first">
        {prio.data?.length ? (
          <table className="tbl">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding</th>
                <th>Why it ranks here</th>
                <th className="num">Priority</th>
              </tr>
            </thead>
            <tbody>
              {prio.data.map((f) => (
                <tr key={f.id}>
                  <td>
                    <Sev s={f.severity} />
                  </td>
                  <td>
                    <Link href={`/findings/${f.id}`}>{f.title}</Link>
                    <div className="small mono muted">
                      {f.ref} · {f.resource_id}
                    </div>
                  </td>
                  <td className="small">{f.why}</td>
                  <td className="num">{f.priority_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No open findings to rank.</Empty>
        )}
      </Card>
      <Card
        title="Executive narrative (optional, AI-assisted)"
        actions={
          canWrite(me) && (
            <button className="btn" disabled={busy} onClick={summarise}>
              {busy ? "Writing…" : "Write narrative"}
            </button>
          )
        }
      >
        <p className="small muted">
          Uses a language model only if an administrator configured one. It receives finding titles, severities and fix
          text, never evidence, resource names, account IDs or credentials. References it invents are removed.
        </p>
        {sum && !sum.enabled && <p>{sum.note}</p>}
        {sum && sum.enabled && (
          <div className="stack">
            <p className="caveat small">{sum.label}</p>
            {sum.note && <p className="small">{sum.note}</p>}
            <p className="pre">{sum.text}</p>
            {sum.removed_unknown_refs && sum.removed_unknown_refs.length > 0 && (
              <p className="small caveat">Removed references the model made up: {sum.removed_unknown_refs.join(", ")}</p>
            )}
          </div>
        )}
      </Card>
    </>
  );
}
