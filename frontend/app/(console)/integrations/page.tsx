"use client";

import Link from "next/link";
import type { ProviderInfo } from "@/lib/types";
import { Card, ErrorBox, Loading, PageHead, Pill, useLoad } from "@/components/ui";

// What this deployment can actually connect to. Labels come from the
// provider plugins; nothing here claims an integration that does not exist.
export default function Integrations() {
  const { data, error, loading } = useLoad<ProviderInfo[]>("/api/providers");
  return (
    <>
      <PageHead title="Integrations" sub="Cloud providers and services this deployment can assess, and how far each one goes." />
      <ErrorBox msg={error} />
      {loading && !data ? (
        <Loading />
      ) : (
        [1, 2].map((t) => (
          <Card key={t} title={t === 1 ? "Major cloud providers" : "Additional providers and S3-compatible storage"}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Coverage</th>
                  <th>Sign-in</th>
                  <th>Modules</th>
                </tr>
              </thead>
              <tbody>
                {(data ?? [])
                  .filter((p) => p.tier === t)
                  .map((p) => (
                    <tr key={p.id}>
                      <td>
                        {["aws", "azure", "gcp", "oci"].includes(p.id) ? <Link href={`/providers/${p.id}`}>{p.name}</Link> : p.name}
                        <div className="small muted">{p.summary}</div>
                      </td>
                      <td>
                        <Pill tone={p.status === "planned" ? "dim" : "warn"}>{p.status === "planned" ? "Planned" : "Partial"}</Pill>
                      </td>
                      <td className="small">
                        {p.auth_methods.length
                          ? p.auth_methods.map((m) => (
                              <div key={m.id} className={m.available ? "" : "muted"}>
                                {m.label}
                                {m.available ? "" : " (needs host setup)"}
                              </div>
                            ))
                          : "—"}
                      </td>
                      <td className="small">
                        {p.modules.filter((m) => m.status === "implemented").length} implemented ·{" "}
                        {p.modules.filter((m) => m.status !== "implemented").length} planned
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </Card>
        ))
      )}
      <Card title="Other integrations">
        <table className="tbl small">
          <tbody>
            <tr>
              <td>Language model for executive narrative</td>
              <td>
                <Pill>Optional</Pill>
              </td>
              <td>Off unless an administrator sets CLOUDSEC_AI_PROVIDER and an API key on the server. Receives no evidence or credentials.</td>
            </tr>
            <tr>
              <td>Ticketing (Jira and similar), SIEM export, chat notifications</td>
              <td>
                <Pill tone="dim">Not implemented</Pill>
              </td>
              <td>Export findings through the API or reports for now.</td>
            </tr>
          </tbody>
        </table>
      </Card>
    </>
  );
}
