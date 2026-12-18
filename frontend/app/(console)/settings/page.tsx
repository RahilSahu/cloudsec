"use client";

import { useState } from "react";
import { api, qs } from "@/lib/api";
import { useMe } from "@/components/shell";
import { Card, Empty, ErrorBox, PageHead, Pill, useLoad } from "@/components/ui";
import { title, when } from "@/lib/format";

type User = { id: string; email: string; full_name: string; role: string; is_active: boolean; mfa_enabled: boolean; last_login_at?: string | null };
type Audit = { id: string; created_at: string; action: string; user_id: string | null; ip: string | null; target_type: string | null; target_id: string | null; detail: Record<string, unknown> };

export default function Settings() {
  const me = useMe();
  const isAdmin = me?.user.role === "admin";
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [pw, setPw] = useState({ current_password: "", new_password: "" });
  const [mfa, setMfa] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [disablePw, setDisablePw] = useState("");
  const users = useLoad<User[]>(isAdmin ? "/api/users" : null);
  const [nu, setNu] = useState({ email: "", full_name: "", role: "assessor", password: "" });
  const [auditFilter, setAuditFilter] = useState("");
  const audit = useLoad<Audit[]>(isAdmin ? `/api/audit${qs({ action: auditFilter, limit: 200 })}` : null);

  async function run(fn: () => Promise<void>, ok: string) {
    setErr("");
    setMsg("");
    try {
      await fn();
      setMsg(ok);
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  return (
    <>
      <PageHead title="Settings" sub={`${me?.user.email} · ${me?.user.role}`} />
      <ErrorBox msg={err} />
      {msg && <div className="alert ok">{msg}</div>}
      <div className="grid2">
        <Card title="Password">
          <div className="stack">
            <input type="password" autoComplete="current-password" placeholder="Current password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} />
            <input type="password" autoComplete="new-password" placeholder="New password (12+ characters)" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} />
            <button
              className="btn"
              disabled={pw.new_password.length < 12}
              onClick={() =>
                run(async () => {
                  await api("/api/auth/password", "POST", pw);
                  setPw({ current_password: "", new_password: "" });
                }, "Password changed. Other sessions were signed out.")
              }
            >
              Change password
            </button>
          </div>
        </Card>
        <Card title="Multi-factor authentication">
          {me?.user.mfa_enabled ? (
            <div className="stack">
              <p>
                <Pill tone="ok">On</Pill>
              </p>
              <input type="password" placeholder="Password" value={disablePw} onChange={(e) => setDisablePw(e.target.value)} />
              <input inputMode="numeric" maxLength={6} placeholder="Current 6-digit code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
              <button className="btn danger" onClick={() => run(async () => { await api("/api/auth/mfa/disable", "POST", { password: disablePw, code }); window.location.reload(); }, "MFA turned off.")}>
                Turn off MFA
              </button>
            </div>
          ) : mfa ? (
            <div className="stack">
              <p className="small muted">Add this key to your authenticator app. It is shown only once.</p>
              <code className="secret">{mfa.secret}</code>
              <input inputMode="numeric" maxLength={6} placeholder="6-digit code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
              <button className="btn primary" onClick={() => run(async () => { await api("/api/auth/mfa/enable", "POST", { code }); setMfa(null); window.location.reload(); }, "MFA turned on.")}>
                Turn on MFA
              </button>
            </div>
          ) : (
            <button className="btn primary" onClick={() => run(async () => setMfa(await api("/api/auth/mfa/setup", "POST")), "")}>
              Set up MFA
            </button>
          )}
        </Card>
      </div>
      {isAdmin && (
        <>
          <Card title="Users">
            {users.data?.length ? (
              <table className="tbl">
                <tbody>
                  {users.data.map((u) => (
                    <tr key={u.id}>
                      <td>
                        {u.full_name || u.email}
                        <div className="small muted">{u.email}</div>
                      </td>
                      <td>
                        <select
                          aria-label="Role"
                          value={u.role}
                          disabled={u.id === me?.user.id}
                          onChange={(e) => run(async () => { await api(`/api/users/${u.id}`, "PATCH", { role: e.target.value }); users.reload(); }, "Role updated.")}
                        >
                          {["viewer", "assessor", "admin"].map((r) => (
                            <option key={r} value={r}>
                              {title(r)}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>{u.mfa_enabled ? <Pill tone="ok">MFA</Pill> : <Pill tone="warn">No MFA</Pill>}</td>
                      <td>
                        {u.id !== me?.user.id && (
                          <button className="btn ghost" onClick={() => run(async () => { await api(`/api/users/${u.id}`, "PATCH", { is_active: !u.is_active }); users.reload(); }, u.is_active ? "User disabled and signed out." : "User enabled.")}>
                            {u.is_active ? "Disable" : "Enable"}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty>No users.</Empty>
            )}
            <h4>Add a user</h4>
            <div className="row wrap">
              <input type="email" placeholder="Email" value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} />
              <input placeholder="Full name" value={nu.full_name} onChange={(e) => setNu({ ...nu, full_name: e.target.value })} />
              <select aria-label="Role" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>
                {["viewer", "assessor", "admin"].map((r) => (
                  <option key={r} value={r}>
                    {title(r)}
                  </option>
                ))}
              </select>
              <input type="password" autoComplete="new-password" placeholder="Initial password (12+)" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
              <button className="btn" onClick={() => run(async () => { await api("/api/users", "POST", nu); setNu({ email: "", full_name: "", role: "assessor", password: "" }); users.reload(); }, "User added.")}>
                Add
              </button>
            </div>
          </Card>
          <Card
            title="Audit trail"
            actions={<input aria-label="Filter actions" placeholder="Filter, e.g. account. or credential." value={auditFilter} onChange={(e) => setAuditFilter(e.target.value)} />}
          >
            <p className="small muted">Includes every credential use (decrypt for a scan or verification), sign-in, scope, revocation and report download.</p>
            {audit.data?.length ? (
              <table className="tbl small">
                <tbody>
                  {audit.data.map((a) => (
                    <tr key={a.id}>
                      <td className="muted">{when(a.created_at)}</td>
                      <td className="mono">{a.action}</td>
                      <td className="mono">{a.target_type ? `${a.target_type}:${a.target_id}` : ""}</td>
                      <td className="mono">{a.ip ?? ""}</td>
                      <td className="mono wrap">{Object.keys(a.detail || {}).length ? JSON.stringify(a.detail) : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty>No audit events match.</Empty>
            )}
          </Card>
        </>
      )}
    </>
  );
}
