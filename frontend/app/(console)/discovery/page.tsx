"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { api, qs } from "@/lib/api";
import { canWrite, useMe } from "@/components/shell";
import { Card, Empty, ErrorBox, Json, PageHead, Pill, confidenceTone, useLoad } from "@/components/ui";
import { title, when } from "@/lib/format";

type Provider = {
  provider: string;
  name: string;
  confidence: string;
  points: number;
  indicator_kinds: string[];
  role: string;
  edge_only: boolean;
  services: { service: string; category: string; evidence: string[] }[];
  caveats: string[];
  assessable_with: string[];
};
type Rec = { provider: string; confidence: string; platform_providers: string[]; caveats: string[]; prompt: string };
type Result = {
  target: { kind: string; host: string; url: string; ip: string; raw: string };
  providers: Provider[];
  infrastructure: Provider[];
  saas: Provider[];
  storage_references: { provider: string; service: string; name: string; reference: string; found_in: string }[];
  technologies: string[];
  recommendations: Rec[];
  ownership_note: string;
  errors: string[];
  dns: Record<string, string[]>;
  http: unknown[];
  tls: unknown;
  ip_info: unknown;
};
type Discovery = { id: string; raw_input: string; status: string; result: Result; error: string; created_at: string; target_kind: string };
type Summary = { id: string; raw_input: string; status: string; created_at: string; summary: { provider: string; name: string; confidence: string; role: string }[] };

function ProviderCard({ p }: { p: Provider }) {
  return (
    <div className="prov">
      <div className="row between">
        <strong>{p.name}</strong>
        <span className="row">
          <Pill tone={confidenceTone(p.confidence)}>{title(p.confidence)} confidence</Pill>
          <Pill>{p.role === "infrastructure" ? "Infrastructure" : p.role === "saas" ? "SaaS / DNS / mail" : "Circumstantial"}</Pill>
        </span>
      </div>
      <ul className="evidence">
        {p.services.map((s) => (
          <li key={s.service}>
            <span className="muted">{s.service}:</span> {s.evidence.join("; ")}
          </li>
        ))}
      </ul>
      {p.caveats.map((c) => (
        <p key={c} className="small caveat">
          {c}
        </p>
      ))}
      <p className="small muted">
        {p.points} evidence points from {p.indicator_kinds.length} independent indicator type(s): {p.indicator_kinds.join(", ")}
      </p>
    </div>
  );
}

export default function DiscoveryPage() {
  const router = useRouter();
  const me = useMe();
  const [input, setInput] = useState("");
  const [err, setErr] = useState("");
  const [current, setCurrent] = useState<Discovery | null>(null);
  const [dismissed, setDismissed] = useState<string[]>([]);
  const [showAll, setShowAll] = useState(false);
  const list = useLoad<Summary[]>("/api/discovery");

  useEffect(() => {
    if (!current || ["completed", "failed"].includes(current.status)) return;
    const t = setInterval(async () => {
      try {
        const d = await api<Discovery>(`/api/discovery/${current.id}`);
        setCurrent(d);
        if (["completed", "failed"].includes(d.status)) list.reload();
      } catch (e) {
        setErr((e as Error).message);
      }
    }, 1500);
    return () => clearInterval(t);
  }, [current, list.reload]);

  async function start(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setShowAll(false);
    setDismissed([]);
    try {
      setCurrent(await api<Discovery>("/api/discovery", "POST", { input }));
    } catch (e2) {
      setErr((e2 as Error).message);
    }
  }

  async function open(id: string) {
    setErr("");
    try {
      setCurrent(await api<Discovery>(`/api/discovery/${id}`));
      setShowAll(false);
      setDismissed([]);
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  const r = current?.status === "completed" ? current.result : null;
  const recs = (r?.recommendations ?? []).filter((x) => !dismissed.includes(x.provider));

  return (
    <>
      <PageHead
        title="Asset Discovery"
        sub="Passive lookups only: DNS, one HTTPS page load, TLS certificate and published IP ranges. Nothing is scanned."
      />
      <Card>
        <form className="row" onSubmit={start}>
          <input
            className="grow"
            aria-label="Target"
            placeholder="Enter a website URL, IP address, domain, storage endpoint, or cloud resource"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            maxLength={2048}
            required
          />
          <button className="btn primary" disabled={!canWrite(me)}>
            Discover
          </button>
        </form>
        <p className="small muted">
          Examples: https://www.example.com · example.com · 203.0.113.10 · mybucket.s3.amazonaws.com · arn:aws:s3:::mybucket
        </p>
      </Card>
      <ErrorBox msg={err} />

      {current && current.status !== "completed" && (
        <Card title={current.raw_input}>
          {current.status === "failed" ? <ErrorBox msg={current.error || "Discovery failed."} /> : <p className="muted">Discovery is {current.status}…</p>}
        </Card>
      )}

      {r && current && (
        <>
          {recs.map((rec) => (
            <div className="prompt" key={rec.provider} role="dialog" aria-label="Assessment suggestion">
              <p className="prompt-q">{rec.prompt}</p>
              <p className="small muted">
                Confidence: {title(rec.confidence)}. {rec.caveats.join(" ")} Hosting by a provider does not show that you
                own or may test the account; the next steps record your authorisation first.
              </p>
              <div className="row">
                <button
                  className="btn primary"
                  onClick={() => router.push(`/assess${qs({ discovery: current.id, provider: rec.platform_providers[0] })}`)}
                >
                  Yes, continue
                </button>
                <button className="btn" onClick={() => router.push(`/assess${qs({ discovery: current.id })}`)}>
                  Select another provider
                </button>
                <button className="btn" onClick={() => setShowAll(true)}>
                  Perform multi-cloud discovery
                </button>
                <button className="btn ghost" onClick={() => setDismissed([...dismissed, rec.provider])}>
                  Cancel
                </button>
              </div>
            </div>
          ))}

          <Card title={`Results for ${current.raw_input}`} actions={<span className="small muted">{when(current.created_at)}</span>}>
            <p className="small notice">{r.ownership_note}</p>
            {r.infrastructure.length === 0 && <Empty>No cloud hosting or storage provider was identified from passive evidence.</Empty>}
            {r.infrastructure.map((p) => (
              <ProviderCard key={p.provider} p={p} />
            ))}
            {r.storage_references.length > 0 && (
              <>
                <h3>Storage referenced by the site</h3>
                <table className="tbl">
                  <tbody>
                    {r.storage_references.map((s) => (
                      <tr key={s.provider + s.name}>
                        <td>{s.provider}</td>
                        <td className="mono">{s.name}</td>
                        <td className="small muted">{s.found_in}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
            {(showAll || recs.length === 0) && r.saas.length > 0 && (
              <>
                <h3>Other providers (DNS, mail, SaaS or circumstantial)</h3>
                {r.saas.map((p) => (
                  <ProviderCard key={p.provider} p={p} />
                ))}
              </>
            )}
            {showAll && (
              <div className="row">
                <Link className="btn" href={`/external${qs({ discovery: current.id })}`}>
                  Review external attack surface
                </Link>
                <Link className="btn" href={`/assess${qs({ discovery: current.id, multi: 1 })}`}>
                  Assess several providers
                </Link>
              </div>
            )}
            {r.technologies.length > 0 && (
              <p className="small">
                Technologies seen: {r.technologies.join(", ")}
              </p>
            )}
            {r.errors.length > 0 && (
              <details>
                <summary className="small">Lookups that failed ({r.errors.length})</summary>
                <ul className="small">
                  {r.errors.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              </details>
            )}
            <details>
              <summary className="small">Raw evidence (DNS, HTTP, TLS, IP ownership)</summary>
              <Json value={{ dns: r.dns, http: r.http, tls: r.tls, ip_info: r.ip_info }} />
            </details>
          </Card>
        </>
      )}

      <Card title="Recent discoveries">
        {list.data?.length ? (
          <table className="tbl">
            <tbody>
              {list.data.map((d) => (
                <tr key={d.id}>
                  <td>
                    <button className="linkish" onClick={() => open(d.id)}>
                      {d.raw_input}
                    </button>
                  </td>
                  <td>
                    {d.summary?.filter((s) => s.role === "infrastructure").map((s) => (
                      <Pill key={s.provider} tone={confidenceTone(s.confidence)}>
                        {s.name}
                      </Pill>
                    ))}
                  </td>
                  <td className="small muted">{title(d.status)}</td>
                  <td className="small muted">{when(d.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No discoveries yet.</Empty>
        )}
      </Card>
    </>
  );
}
