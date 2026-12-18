"use client";

import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api";
import type { Account } from "@/lib/types";
import { canWrite, useMe } from "@/components/shell";
import { Card, Empty, ErrorBox, Loading, PageHead, Pill, useLoad } from "@/components/ui";
import { title, when } from "@/lib/format";

export default function AccountsPage() {
  const me = useMe();
  const { data, error, loading, reload } = useLoad<Account[]>("/api/accounts");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function act(a: Account, what: "verify" | "revoke") {
    setErr("");
    setMsg("");
    if (what === "revoke" && !window.confirm(`Disconnect ${a.name}? The stored credential is destroyed immediately and running scans stop.`)) return;
    try {
      const r = await api<Account & { next_step?: string }>(`/api/accounts/${a.id}/${what}`, "POST");
      setMsg(what === "revoke" ? r.next_step ?? "Disconnected." : `${a.name} verified again.`);
      reload();
    } catch (e) {
      setErr((e as Error).message);
      reload();
    }
  }

  return (
    <>
      <PageHead
        title="Cloud Accounts"
        sub="Connected with read-only identities. Secrets are encrypted at rest and cannot be read back through the API."
        actions={
          canWrite(me) && (
            <Link className="btn primary" href="/assess">
              Connect an account
            </Link>
          )
        }
      />
      <ErrorBox msg={error || err} />
      {msg && <div className="alert ok">{msg}</div>}
      <Card>
        {loading && !data ? (
          <Loading />
        ) : data?.length ? (
          <table className="tbl">
            <thead>
              <tr>
                <th>Account</th>
                <th>Identity</th>
                <th>Credential</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td>
                    {a.name} <Pill>{a.provider}</Pill>
                    <div className="mono small muted">{a.account_ref}</div>
                  </td>
                  <td className="small">
                    <span className="mono">{a.identity?.principal ?? "—"}</span>
                    {(a.identity?.warnings ?? []).map((w) => (
                      <div key={w} className="caveat">
                        {w}
                      </div>
                    ))}
                  </td>
                  <td className="small">
                    {title(a.auth_method)}
                    {Object.entries(a.masked || {}).map(([k, v]) => (
                      <div key={k} className="mono muted">
                        {k}: {v}
                      </div>
                    ))}
                  </td>
                  <td>
                    <Pill tone={a.status === "verified" ? "ok" : a.status === "revoked" ? "dim" : "bad"}>{title(a.status)}</Pill>
                    <div className="small muted">{a.status === "revoked" ? `revoked ${when(a.revoked_at)}` : `checked ${when(a.verified_at)}`}</div>
                  </td>
                  <td className="row">
                    {canWrite(me) && a.status !== "revoked" && (
                      <>
                        <button className="btn ghost" onClick={() => act(a, "verify")}>
                          Re-verify
                        </button>
                        <button className="btn danger" onClick={() => act(a, "revoke")}>
                          Revoke
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No cloud accounts connected yet.</Empty>
        )}
      </Card>
    </>
  );
}
