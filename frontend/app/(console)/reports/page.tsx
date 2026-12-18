"use client";

import { useState } from "react";
import { api, qs } from "@/lib/api";
import type { Assessment } from "@/lib/types";
import { canWrite, useMe } from "@/components/shell";
import { Card, Empty, ErrorBox, PageHead, Pill, useLoad } from "@/components/ui";
import { title, when } from "@/lib/format";

type Report = { id: string; title: string; version: string; assessment_ids: string[]; finding_count: number; created_at: string; has_pdf: boolean; branding: Record<string, string> };
const FINISHED = ["completed", "completed_with_errors"];

function readLogo(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!["image/png", "image/jpeg"].includes(file.type)) return reject(new Error("The logo must be a PNG or JPEG image."));
    if (file.size > 300_000) return reject(new Error("The logo must be under 300 KB."));
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(new Error("Could not read the logo file."));
    r.readAsDataURL(file);
  });
}

export default function Reports() {
  const me = useMe();
  const reports = useLoad<Report[]>("/api/reports");
  const runs = useLoad<Assessment[]>(`/api/assessments${qs({ limit: 100 })}`);
  const [selected, setSelected] = useState<string[]>([]);
  const [rtitle, setTitle] = useState("Cloud Security Assessment Report");
  const [version, setVersion] = useState("");
  const [b, setB] = useState({ company_name: "", client_name: "", assessor_name: me?.user.full_name ?? "", assessor_title: "Penetration Tester", assessor_email: "", classification: "Confidential", primary_color: "#3b6ef5" });
  const [logo, setLogo] = useState("");
  const [suppressed, setSuppressed] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const finished = (runs.data ?? []).filter((r) => FINISHED.includes(r.status));

  async function create() {
    setErr("");
    setBusy(true);
    try {
      await api("/api/reports", "POST", {
        title: rtitle,
        assessment_ids: selected,
        version: version || null,
        branding: { ...b, ...(logo ? { logo } : {}) },
        include_suppressed: suppressed,
        pdf: true,
      });
      setSelected([]);
      setVersion("");
      reports.reload();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const field = (k: keyof typeof b, label: string, type = "text") => (
    <label>
      {label}
      <input type={type} value={b[k]} onChange={(e) => setB({ ...b, [k]: e.target.value })} />
    </label>
  );

  return (
    <>
      <PageHead title="Reports" sub="HTML and PDF reports built from finished runs. Evidence is redacted and no credential is ever included." />
      <ErrorBox msg={err || reports.error} />
      {canWrite(me) && (
        <Card title="New report">
          <div className="stack">
            <h4>Runs to include</h4>
            {finished.length ? (
              <div className="checks">
                {finished.map((r) => (
                  <label key={r.id} className="radio">
                    <input type="checkbox" checked={selected.includes(r.id)} onChange={(e) => setSelected(e.target.checked ? [...selected, r.id] : selected.filter((x) => x !== r.id))} />
                    <Pill>{r.provider}</Pill> {r.kind === "external" ? ((r.options?.hosts as string[]) ?? []).join(", ") : r.modules.map(title).join(", ")}{" "}
                    <span className="small muted">{when(r.finished_at)}</span>
                    {r.status === "completed_with_errors" && <Pill tone="warn">some checks could not run</Pill>}
                  </label>
                ))}
              </div>
            ) : (
              <Empty>No finished runs yet.</Empty>
            )}
            <div className="grid2">
              <label>
                Report title
                <input value={rtitle} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
              </label>
              <label>
                Version (blank = next version)
                <input value={version} placeholder="e.g. 1.0" onChange={(e) => setVersion(e.target.value)} />
              </label>
              {field("company_name", "Your company")}
              {field("client_name", "Client")}
              {field("assessor_name", "Assessor name")}
              {field("assessor_title", "Assessor title")}
              {field("assessor_email", "Assessor email", "email")}
              {field("classification", "Classification")}
              <label>
                Accent colour
                <input type="color" value={b.primary_color} onChange={(e) => setB({ ...b, primary_color: e.target.value })} />
              </label>
              <label>
                Logo (PNG or JPEG, under 300 KB)
                <input
                  type="file"
                  accept="image/png,image/jpeg"
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    if (!f) return setLogo("");
                    try {
                      setLogo(await readLogo(f));
                    } catch (x) {
                      setErr((x as Error).message);
                    }
                  }}
                />
              </label>
            </div>
            <label className="radio">
              <input type="checkbox" checked={suppressed} onChange={(e) => setSuppressed(e.target.checked)} />
              Include accepted-risk and false-positive findings (listed separately)
            </label>
            <div className="row">
              <button className="btn primary" disabled={busy || !selected.length || rtitle.trim().length < 3} onClick={create}>
                {busy ? "Building…" : "Build report"}
              </button>
            </div>
          </div>
        </Card>
      )}
      <Card title="Reports">
        {reports.data?.length ? (
          <table className="tbl">
            <thead>
              <tr>
                <th>Title</th>
                <th>Version</th>
                <th className="num">Findings</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {reports.data.map((r) => (
                <tr key={r.id}>
                  <td>{r.title}</td>
                  <td>{r.version}</td>
                  <td className="num">{r.finding_count}</td>
                  <td className="small muted">{when(r.created_at)}</td>
                  <td className="row">
                    <a className="btn ghost" href={`/api/reports/${r.id}/html`} target="_blank" rel="noopener noreferrer">
                      View HTML
                    </a>
                    <a className="btn ghost" href={`/api/reports/${r.id}/html?download=1`}>
                      Download HTML
                    </a>
                    {r.has_pdf && (
                      <a className="btn ghost" href={`/api/reports/${r.id}/pdf`}>
                        PDF
                      </a>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No reports yet.</Empty>
        )}
      </Card>
    </>
  );
}
