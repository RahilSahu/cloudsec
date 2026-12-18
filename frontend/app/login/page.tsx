"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState, type FormEvent } from "react";
import { api } from "@/lib/api";

type LoginOut = { mfa_required: boolean; mfa_setup_required: boolean };

function LoginInner() {
  const router = useRouter();
  const params = useSearchParams();
  const [step, setStep] = useState<"password" | "mfa" | "enrol">("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [enrol, setEnrol] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const s = params.get("step");
    if (s === "mfa" || s === "enrol") setStep(s);
  }, [params]);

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

  const submitPassword = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const r = await api<LoginOut>("/api/auth/login", "POST", { email, password });
      setPassword("");
      if (r.mfa_required) setStep("mfa");
      else if (r.mfa_setup_required) setStep("enrol");
      else router.replace("/");
    });
  };

  const submitCode = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      await api("/api/auth/mfa/verify", "POST", { code });
      router.replace("/");
    });
  };

  const startEnrol = () =>
    run(async () => {
      setEnrol(await api<{ secret: string; otpauth_uri: string }>("/api/auth/mfa/setup", "POST"));
    });

  const finishEnrol = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      await api("/api/auth/mfa/enable", "POST", { code });
      setEnrol(null);
      router.replace("/");
    });
  };

  return (
    <div className="login-wrap">
      <div className="login card">
        <div className="brand big">
          <span className="logo" aria-hidden>
            ◈
          </span>
          <span>
            CloudSec
            <small>Multi-cloud security assessment</small>
          </span>
        </div>
        {err && (
          <div className="alert err" role="alert">
            {err}
          </div>
        )}
        {step === "password" && (
          <form onSubmit={submitPassword} className="stack">
            <label>
              Email
              <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </label>
            <label>
              Password
              <input
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            <button className="btn primary" disabled={busy}>
              Sign in
            </button>
          </form>
        )}
        {step === "mfa" && (
          <form onSubmit={submitCode} className="stack">
            <p className="muted">Enter the 6-digit code from your authenticator app.</p>
            <input
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              maxLength={6}
              required
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
            />
            <button className="btn primary" disabled={busy}>
              Verify
            </button>
          </form>
        )}
        {step === "enrol" && (
          <div className="stack">
            <p>This deployment requires multi-factor authentication. Add an authenticator app to continue.</p>
            {!enrol ? (
              <button className="btn primary" onClick={startEnrol} disabled={busy}>
                Set up authenticator
              </button>
            ) : (
              <form onSubmit={finishEnrol} className="stack">
                <p className="muted small">
                  Add this key to your authenticator app (time-based, 6 digits). It is shown only once.
                </p>
                <code className="secret">{enrol.secret}</code>
                <details>
                  <summary className="small">Setup link for apps that accept otpauth URIs</summary>
                  <code className="wrap small">{enrol.otpauth_uri}</code>
                </details>
                <input
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  required
                  placeholder="6-digit code"
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                />
                <button className="btn primary" disabled={busy}>
                  Turn on MFA
                </button>
              </form>
            )}
          </div>
        )}
        <p className="muted small foot">Only assess systems you are authorised to test.</p>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense>
      <LoginInner />
    </Suspense>
  );
}
