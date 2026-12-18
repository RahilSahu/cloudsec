"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { accountTarget, day, isoInDays, title } from "@/lib/format";
import type { Account, Assessment, AuthMethod, ProviderInfo, Scope } from "@/lib/types";
import { canWrite, useMe } from "@/components/shell";
import { Card, ErrorBox, PageHead, Pill, confidenceTone, useLoad } from "@/components/ui";
import { CredentialFields } from "@/components/credform";
import { PermissionTemplate } from "@/components/template";
import { RunProgress } from "@/components/progress";

const STEPS = [
  "Target",
  "Provider",
  "Read-only identity",
  "Credentials",
  "Verify connection",
  "Scope",
  "Authorisation",
  "Modules",
  "Review",
  "Launch",
];

type DiscoverySlim = {
  id: string;
  raw_input: string;
  status: string;
  result?: { infrastructure?: { provider: string; name: string; confidence: string; assessable_with: string[] }[] };
};

type ResourceRule = { resource_type: string; pattern: string };

function Wizard() {
  const params = useSearchParams();
  const me = useMe();
  const discoveryId = params.get("discovery") || "";
  const [step, setStep] = useState(0);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const providers = useLoad<ProviderInfo[]>("/api/providers");
  const accounts = useLoad<Account[]>("/api/accounts");
  const discovery = useLoad<DiscoverySlim>(discoveryId ? `/api/discovery/${discoveryId}` : null);

  // step 1/2
  const [multi, setMulti] = useState(params.get("multi") === "1");
  const [mode, setMode] = useState<"new" | "existing">("new");
  const [providerId, setProviderId] = useState(params.get("provider") || "");
  const [existingIds, setExistingIds] = useState<string[]>([]);
  // step 3/4
  const [template, setTemplate] = useState<Record<string, unknown> | null>(null);
  const [methodId, setMethodId] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [accountName, setAccountName] = useState("");
  // step 5
  const [connected, setConnected] = useState<Account | null>(null);
  // step 6/7
  const [rules, setRules] = useState<ResourceRule[]>([]);
  const [excl, setExcl] = useState<ResourceRule[]>([]);
  const [scopeName, setScopeName] = useState("");
  const [attestation, setAttestation] = useState("");
  const [expiryDays, setExpiryDays] = useState(14);
  const [allowAnon, setAllowAnon] = useState(false);
  const [allowInspect, setAllowInspect] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [scope, setScope] = useState<Scope | null>(null);
  // step 8
  const [modules, setModules] = useState<Record<string, string[]>>({});
  const [options, setOptions] = useState<{ org_domains: string; access_key_max_age_days: string; inspection_key_limit: string; regions: string }>({
    org_domains: "",
    regions: "",
    access_key_max_age_days: "90",
    inspection_key_limit: "1000",
  });
  // step 10
  const [runs, setRuns] = useState<Assessment[]>([]);

  const provider = useMemo(() => providers.data?.find((p) => p.id === providerId), [providers.data, providerId]);
  const verified = useMemo(() => (accounts.data ?? []).filter((a) => a.status === "verified"), [accounts.data]);
  const chosen: Account[] = useMemo(() => {
    if (mode === "new") return connected ? [connected] : [];
    return verified.filter((a) => existingIds.includes(a.id));
  }, [mode, connected, verified, existingIds]);
  const chosenProviders = useMemo(() => Array.from(new Set(chosen.map((a) => a.provider))), [chosen]);
  const method: AuthMethod | undefined = provider?.auth_methods.find((m) => m.id === methodId);

  useEffect(() => {
    if (multi) setMode("existing");
  }, [multi]);

  useEffect(() => {
    if (!provider) return;
    const pref = provider.auth_methods.find((m) => m.available && m.preferred) ?? provider.auth_methods.find((m) => m.available);
    setMethodId(pref?.id ?? "");
    setValues({});
    setTemplate(null);
    api<{ template: Record<string, unknown> }>(`/api/providers/${provider.id}/permissions`)
      .then((r) => setTemplate(r.template))
      .catch((e) => setErr((e as Error).message));
  }, [provider]);

  // Default modules: every implemented, non-opt-in module of each provider.
  useEffect(() => {
    const next: Record<string, string[]> = {};
    for (const pid of chosenProviders) {
      const p = providers.data?.find((x) => x.id === pid);
      next[pid] = modules[pid] ?? (p?.modules.filter((m) => m.status === "implemented" && !m.opt_in).map((m) => m.id) ?? []);
    }
    setModules(next);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [chosenProviders.join(","), providers.data]);

  useEffect(() => {
    if (!scopeName && chosen.length) setScopeName(`${chosen.map((a) => a.name).join(", ")} assessment`.slice(0, 190));
  }, [chosen, scopeName]);

  async function run(fn: () => Promise<void>) {
    setErr("");
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const connect = () =>
    run(async () => {
      if (!provider || !method) throw new Error("Choose a provider and sign-in method.");
      const mods = provider.modules.filter((m) => m.status === "implemented" && !m.opt_in).map((m) => m.id);
      const acct = await api<Account>("/api/accounts", "POST", {
        provider: provider.id,
        name: accountName || provider.name,
        auth_method: method.id,
        values,
        modules: mods,
      });
      setValues({}); // drop secrets from browser memory as soon as the server has them
      setConnected(acct);
      accounts.reload();
      setStep(4);
    });

  const createScope = () =>
    run(async () => {
      const targets: Record<string, string>[] = chosen.map((a) => accountTarget(a.provider, a.account_ref));
      for (const r of rules) {
        if (r.pattern.trim()) for (const p of chosenProviders) targets.push({ type: "resource", provider: p, resource_type: r.resource_type || "*", pattern: r.pattern.trim() });
      }
      const exclusions: Record<string, string>[] = [];
      for (const r of excl) {
        if (r.pattern.trim()) for (const p of chosenProviders) exclusions.push({ type: "resource", provider: p, resource_type: r.resource_type || "*", pattern: r.pattern.trim() });
      }
      const s = await api<Scope>("/api/scopes", "POST", {
        name: scopeName,
        providers: chosenProviders,
        targets,
        exclusions,
        attestation,
        confirm_authorized: confirm,
        expires_at: isoInDays(expiryDays),
        discovery_id: discoveryId || null,
        allow_anonymous_verification: allowAnon,
        allow_data_inspection: allowInspect,
        allow_active_external: false,
      });
      setScope(s);
      setStep(7);
    });

  const launch = () =>
    run(async () => {
      if (!scope) throw new Error("Record the authorisation first.");
      const opts: Record<string, unknown> = {};
      const domains = options.org_domains.split(/[\s,]+/).filter(Boolean);
      if (domains.length) opts.org_domains = domains;
      if (chosenProviders.includes("aws")) opts.access_key_max_age_days = Number(options.access_key_max_age_days) || 90;
      const regions = options.regions.split(/[\s,]+/).map((r) => r.trim().toLowerCase()).filter(Boolean);
      if (chosenProviders.includes("aws") && regions.length) {
        const bad = regions.filter((r) => !/^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d$/.test(r));
        if (bad.length) throw new Error(`Not an AWS region name: ${bad.join(", ")}. Use names such as ap-south-1.`);
        opts.regions = regions;
      }
      if (allowInspect) opts.inspection_key_limit = Number(options.inspection_key_limit) || 1000;
      if (chosen.length === 1) {
        const a = await api<Assessment>("/api/assessments", "POST", {
          scope_id: scope.id,
          account_id: chosen[0].id,
          modules: modules[chosen[0].provider] ?? [],
          options: opts,
        });
        setRuns([a]);
      } else {
        const list = await api<Assessment[]>("/api/assessments/batch", "POST", {
          scope_id: scope.id,
          items: chosen.map((a) => ({ account_id: a.id, modules: modules[a.provider] ?? [] })),
          options: opts,
        });
        setRuns(list);
      }
      setStep(9);
    });

  const canNext: boolean[] = [
    true,
    mode === "new" ? !!provider && provider.status !== "planned" : chosen.length > 0,
    true,
    true,
    chosen.length > 0,
    chosen.length > 0,
    !!scope,
    chosen.every((a) => (modules[a.provider] ?? []).some((m) => !providers.data?.find((p) => p.id === a.provider)?.modules.find((x) => x.id === m)?.opt_in)),
    true,
    false,
  ];

  function next() {
    setErr("");
    let n = step + 1;
    if (mode === "existing" && (n === 2 || n === 3)) n = 4; // already connected and verified
    setStep(Math.min(n, STEPS.length - 1));
  }
  function back() {
    setErr("");
    let n = step - 1;
    if (mode === "existing" && (n === 2 || n === 3)) n = 1;
    if (step === 7 && scope) n = 7; // the authorisation record cannot be edited, only revoked
    setStep(Math.max(0, n));
  }

  if (!canWrite(me)) {
    return (
      <>
        <PageHead title="Multi-Cloud Assessment" />
        <ErrorBox msg="Your role is read-only. An assessor or admin can start assessments." />
      </>
    );
  }

  const infra = discovery.data?.result?.infrastructure ?? [];
  const tier = (t: number) => (providers.data ?? []).filter((p) => p.tier === t);

  return (
    <>
      <PageHead title="Multi-Cloud Assessment" sub="A guided, read-only assessment. Nothing runs until the last step." />
      <ol className="steps" aria-label="Wizard steps">
        {STEPS.map((s, i) => (
          <li key={s} className={i === step ? "on" : i < step ? "done" : ""}>
            <span>{i + 1}</span>
            {s}
          </li>
        ))}
      </ol>
      <ErrorBox msg={err} />

      <Card title={`${step + 1}. ${STEPS[step]}`}>
        {step === 0 && (
          <div className="stack">
            {discoveryId && discovery.data && (
              <div className="notice">
                <p>
                  Starting from the discovery of <strong>{discovery.data.raw_input}</strong>.
                </p>
                {infra.length > 0 ? (
                  <p className="small">
                    Detected:{" "}
                    {infra.map((p) => (
                      <Pill key={p.provider} tone={confidenceTone(p.confidence)}>
                        {p.name} ({p.confidence})
                      </Pill>
                    ))}
                  </p>
                ) : (
                  <p className="small">No hosting provider was identified.</p>
                )}
                <p className="small muted">
                  Discovery shows who serves the site. It does not prove who owns the cloud account, so you will connect an
                  account you control and record your authorisation.
                </p>
              </div>
            )}
            <fieldset className="choice">
              <legend>What do you want to assess?</legend>
              <label className="radio">
                <input type="radio" checked={!multi && mode === "new"} onChange={() => { setMulti(false); setMode("new"); }} />
                Connect a new cloud account with a read-only identity
              </label>
              <label className="radio">
                <input type="radio" checked={!multi && mode === "existing"} onChange={() => { setMulti(false); setMode("existing"); }} />
                Use one account that is already connected
              </label>
              <label className="radio">
                <input type="radio" checked={multi} onChange={() => setMulti(true)} />
                Assess several connected accounts across providers in one run
              </label>
            </fieldset>
          </div>
        )}

        {step === 1 && mode === "new" && (
          <div className="stack">
            {[1, 2].map((t) => (
              <div key={t}>
                <h3>{t === 1 ? "Major providers" : "Additional providers"}</h3>
                <div className="tiles">
                  {tier(t).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className={`tile ${p.id === providerId ? "on" : ""}`}
                      disabled={p.status === "planned"}
                      onClick={() => setProviderId(p.id)}
                    >
                      <strong>{p.name}</strong>
                      <Pill tone={p.status === "planned" ? "dim" : "warn"}>{p.status === "planned" ? "Planned" : "Partial coverage"}</Pill>
                      <span className="small muted">{p.summary}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {step === 1 && mode === "existing" && (
          <div className="stack">
            {verified.length === 0 && (
              <p>
                No verified accounts yet. <Link href="/accounts">Connect one</Link> or go back and choose a new account.
              </p>
            )}
            {verified.map((a) => (
              <label key={a.id} className="radio">
                <input
                  type={multi ? "checkbox" : "radio"}
                  name="acct"
                  checked={existingIds.includes(a.id)}
                  onChange={(e) =>
                    setExistingIds(multi ? (e.target.checked ? [...existingIds, a.id] : existingIds.filter((x) => x !== a.id)) : [a.id])
                  }
                />
                {a.name} <Pill>{a.provider}</Pill> <span className="mono small">{a.account_ref}</span>
              </label>
            ))}
          </div>
        )}

        {step === 2 && provider && (
          <div className="stack">
            <p>
              Create this identity in your {provider.name} account <strong>before</strong> entering any credential. It can
              read configuration only. Never use root or administrator keys.
            </p>
            {template ? <PermissionTemplate t={template} /> : <p className="muted">Loading template…</p>}
          </div>
        )}

        {step === 3 && provider && (
          <div className="stack">
            <label>
              Account name in this platform
              <input value={accountName} maxLength={200} placeholder={provider.name} onChange={(e) => setAccountName(e.target.value)} />
            </label>
            <label>
              Sign-in method
              <select value={methodId} onChange={(e) => { setMethodId(e.target.value); setValues({}); }}>
                {provider.auth_methods.map((m) => (
                  <option key={m.id} value={m.id} disabled={!m.available}>
                    {m.label}
                    {m.short_lived ? " · short-lived" : ""}
                    {m.preferred ? " · recommended" : ""}
                    {!m.available ? " · needs host setup" : ""}
                  </option>
                ))}
              </select>
            </label>
            {method && <CredentialFields method={method} values={values} onChange={setValues} />}
            <p className="small muted">
              Credentials are encrypted with the platform's key-encryption key, never shown again, never logged and never
              sent to an AI model. You can revoke them at any time from Cloud Accounts.
            </p>
            <div className="row">
              <button className="btn primary" disabled={busy || !method} onClick={connect}>
                {busy ? "Verifying…" : "Connect and verify"}
              </button>
            </div>
          </div>
        )}

        {step === 4 && (
          <div className="stack">
            {chosen.map((a) => (
              <div key={a.id} className="prov">
                <div className="row between">
                  <strong>{a.name}</strong>
                  <Pill tone="ok">Verified</Pill>
                </div>
                <p className="small">
                  {a.provider} account <span className="mono">{a.account_ref}</span> as{" "}
                  <span className="mono">{a.identity?.principal}</span>
                </p>
                {(a.identity?.warnings ?? []).map((w) => (
                  <p key={w} className="small caveat">
                    {w}
                  </p>
                ))}
                {Object.keys(a.permission_check || {}).length > 0 && (
                  <table className="tbl small">
                    <tbody>
                      {Object.entries(a.permission_check).map(([k, v]) => (
                        <tr key={k}>
                          <td>{k}</td>
                          <td>
                            <Pill tone={v.status === "ok" ? "ok" : v.status === "denied" ? "bad" : "dim"}>{v.status}</Pill>
                          </td>
                          <td className="muted">{v.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ))}
          </div>
        )}

        {step === 5 && (
          <div className="stack">
            <p>The scope always includes the account(s) you verified:</p>
            <ul>
              {chosen.map((a) => (
                <li key={a.id}>
                  {a.provider} account <span className="mono">{a.account_ref}</span>
                </li>
              ))}
            </ul>
            <p className="small muted">
              Optionally narrow the scan to matching resources (wildcards allowed, e.g. <span className="mono">prod-*</span>) or
              exclude resources. With no rule, every resource in the account is in scope.
            </p>
            <RuleList label="Only these resources" rules={rules} setRules={setRules} />
            <RuleList label="Exclude these resources" rules={excl} setRules={setExcl} />
          </div>
        )}

        {step === 6 && (
          <div className="stack">
            {scope ? (
              <p>
                Authorisation recorded: <strong>{scope.name}</strong>, valid until {day(scope.expires_at)}.
              </p>
            ) : (
              <>
                <label>
                  Engagement name
                  <input value={scopeName} maxLength={200} onChange={(e) => setScopeName(e.target.value)} />
                </label>
                <label>
                  Authorisation statement (who authorised this and under what agreement)
                  <textarea
                    rows={4}
                    value={attestation}
                    maxLength={5000}
                    placeholder="e.g. Approved by the CISO under engagement letter EL-2026-14, read-only configuration review."
                    onChange={(e) => setAttestation(e.target.value)}
                  />
                </label>
                <label>
                  Authorisation expires after
                  <select value={expiryDays} onChange={(e) => setExpiryDays(Number(e.target.value))}>
                    {[1, 7, 14, 30, 90].map((d) => (
                      <option key={d} value={d}>
                        {d} day{d > 1 ? "s" : ""}
                      </option>
                    ))}
                  </select>
                </label>
                <fieldset className="choice">
                  <legend>Optional checks beyond reading configuration</legend>
                  <label className="radio">
                    <input type="checkbox" checked={allowAnon} onChange={(e) => setAllowAnon(e.target.checked)} />
                    Anonymous verification: make unauthenticated list/read requests to confirm that public access really works.
                    No objects are downloaded.
                  </label>
                  <label className="radio">
                    <input type="checkbox" checked={allowInspect} onChange={(e) => setAllowInspect(e.target.checked)} />
                    Sensitive-data inspection: list object names (not contents) and flag sensitive-looking names, capped and
                    minimised.
                  </label>
                </fieldset>
                <label className="radio strong">
                  <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />I confirm I am
                  authorised to assess every target in this scope.
                </label>
                <div className="row">
                  <button className="btn primary" disabled={busy || !confirm || attestation.trim().length < 20} onClick={createScope}>
                    Record authorisation
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        {step === 7 && (
          <div className="stack">
            {chosenProviders.map((pid) => {
              const p = providers.data?.find((x) => x.id === pid);
              if (!p) return null;
              return (
                <div key={pid}>
                  <h3>{p.name}</h3>
                  {p.modules.map((m) => {
                    const needs =
                      m.opt_in === "anonymous_verification" ? !scope?.allow_anonymous_verification : m.opt_in === "data_inspection" ? !scope?.allow_data_inspection : false;
                    const disabled = m.status !== "implemented" || needs;
                    const on = (modules[pid] ?? []).includes(m.id);
                    return (
                      <label key={m.id} className={`radio ${disabled ? "dim" : ""}`}>
                        <input
                          type="checkbox"
                          disabled={disabled}
                          checked={on && !disabled}
                          onChange={(e) =>
                            setModules({
                              ...modules,
                              [pid]: e.target.checked ? [...(modules[pid] ?? []), m.id] : (modules[pid] ?? []).filter((x) => x !== m.id),
                            })
                          }
                        />
                        <span>
                          {m.name} {m.status !== "implemented" && <Pill tone="dim">Planned</Pill>}
                          {m.opt_in && <Pill tone="warn">Opt-in</Pill>}
                          <span className="small muted block">{m.description}</span>
                          {needs && <span className="small caveat block">Not allowed by the recorded authorisation.</span>}
                        </span>
                      </label>
                    );
                  })}
                </div>
              );
            })}
            <details>
              <summary className="small">Options</summary>
              <div className="stack">
                <label>
                  Your organisation's domains (used to tell internal from external principals)
                  <input value={options.org_domains} onChange={(e) => setOptions({ ...options, org_domains: e.target.value })} placeholder="example.com, example.org" />
                </label>
                {chosenProviders.includes("aws") && (
                  <label>
                    Flag access keys older than (days)
                    <input type="number" min={1} max={3650} value={options.access_key_max_age_days} onChange={(e) => setOptions({ ...options, access_key_max_age_days: e.target.value })} />
                  </label>
                )}
                {chosenProviders.includes("aws") && (
                  <label>
                    AWS regions to scan (leave empty to scan every region enabled in the account)
                    <input value={options.regions} onChange={(e) => setOptions({ ...options, regions: e.target.value })} placeholder="ap-south-1, us-east-1" />
                  </label>
                )}
                {allowInspect && (
                  <label>
                    Maximum object names to list per bucket
                    <input type="number" min={1} max={100000} value={options.inspection_key_limit} onChange={(e) => setOptions({ ...options, inspection_key_limit: e.target.value })} />
                  </label>
                )}
              </div>
            </details>
          </div>
        )}

        {step === 8 && scope && (
          <div className="stack">
            <table className="tbl">
              <tbody>
                <tr>
                  <th>Authorisation</th>
                  <td>
                    {scope.name} · expires {day(scope.expires_at)}
                  </td>
                </tr>
                {chosen.map((a) => (
                  <tr key={a.id}>
                    <th>
                      {a.name} <Pill>{a.provider}</Pill>
                    </th>
                    <td>{(modules[a.provider] ?? []).map(title).join(", ")}</td>
                  </tr>
                ))}
                <tr>
                  <th>Behaviour</th>
                  <td className="small">
                    Read-only API calls with a rate limit. No resource is created, changed or deleted, and object contents are
                    never downloaded.
                    {allowAnon ? " Anonymous verification is on." : ""}
                    {allowInspect ? " Object-name inspection is on." : ""}
                  </td>
                </tr>
              </tbody>
            </table>
            <div className="row">
              <button className="btn primary" disabled={busy} onClick={launch}>
                Start assessment
              </button>
            </div>
          </div>
        )}

        {step === 9 && (
          <div className="stack">
            {runs.map((r) => (
              <RunProgress key={r.id} id={r.id} compact={runs.length > 1} />
            ))}
            <div className="row">
              <Link className="btn" href="/findings">
                View findings
              </Link>
              <Link className="btn" href="/reports">
                Create a report
              </Link>
            </div>
          </div>
        )}
      </Card>

      {step < 9 && (
        <div className="row between">
          <button className="btn ghost" disabled={step === 0} onClick={back}>
            Back
          </button>
          {step !== 3 && step !== 6 && step !== 8 && (
            <button className="btn primary" disabled={!canNext[step]} onClick={next}>
              Next
            </button>
          )}
          {step === 6 && scope && (
            <button className="btn primary" onClick={next}>
              Next
            </button>
          )}
        </div>
      )}
    </>
  );
}

function RuleList({ label, rules, setRules }: { label: string; rules: ResourceRule[]; setRules: (r: ResourceRule[]) => void }) {
  return (
    <div>
      <h4>{label}</h4>
      {rules.map((r, i) => (
        <div className="row" key={i}>
          <input
            placeholder="Resource type, e.g. AWS::S3::Bucket or *"
            value={r.resource_type}
            onChange={(e) => setRules(rules.map((x, j) => (j === i ? { ...x, resource_type: e.target.value } : x)))}
          />
          <input
            placeholder="Name pattern, e.g. prod-*"
            value={r.pattern}
            onChange={(e) => setRules(rules.map((x, j) => (j === i ? { ...x, pattern: e.target.value } : x)))}
          />
          <button className="btn ghost" onClick={() => setRules(rules.filter((_, j) => j !== i))}>
            Remove
          </button>
        </div>
      ))}
      <button className="btn ghost" onClick={() => setRules([...rules, { resource_type: "*", pattern: "" }])}>
        Add rule
      </button>
    </div>
  );
}

export default function AssessPage() {
  return (
    <Suspense>
      <Wizard />
    </Suspense>
  );
}
