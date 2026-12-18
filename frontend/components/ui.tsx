"use client";

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import { statusLabel, title } from "@/lib/format";

export function useLoad<T>(path: string | null, pollMs?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(!!path);
  const alive = useRef(true);
  const reload = useCallback(async () => {
    if (!path) return;
    try {
      const d = await api<T>(path);
      if (alive.current) {
        setData(d);
        setError("");
      }
    } catch (e) {
      if (alive.current) setError((e as Error).message);
    } finally {
      if (alive.current) setLoading(false);
    }
  }, [path]);
  useEffect(() => {
    alive.current = true;
    setLoading(!!path);
    reload();
    let t: ReturnType<typeof setInterval> | undefined;
    if (pollMs) t = setInterval(reload, pollMs);
    return () => {
      alive.current = false;
      if (t) clearInterval(t);
    };
  }, [reload, pollMs, path]);
  return { data, error, loading, reload, setData };
}

export function Sev({ s }: { s: string }) {
  return <span className={`sev sev-${s}`}>{title(s)}</span>;
}

export function Status({ s }: { s: string }) {
  return <span className={`pill st-${s}`}>{statusLabel(s)}</span>;
}

export function Pill({ children, tone = "" }: { children: ReactNode; tone?: string }) {
  return <span className={`pill ${tone}`}>{children}</span>;
}

export function Card({ title: t, children, actions }: { title?: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="card">
      {(t || actions) && (
        <header className="card-h">
          <h2>{t}</h2>
          <div className="row">{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function PageHead({ title: t, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-h">
      <div>
        <h1>{t}</h1>
        {sub && <p className="muted">{sub}</p>}
      </div>
      <div className="row">{actions}</div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function ErrorBox({ msg }: { msg: string }) {
  if (!msg) return null;
  return (
    <div className="alert err" role="alert">
      {msg}
    </div>
  );
}

export function Loading() {
  return <div className="muted pad">Loading…</div>;
}

export function Stat({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) {
  return (
    <div className={`stat ${tone ?? ""}`}>
      <div className="stat-v">{value}</div>
      <div className="stat-l">{label}</div>
    </div>
  );
}

// Horizontal bar list; every number comes from the API.
export function Bars({ rows }: { rows: { label: string; value: number; tone?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="bars">
      {rows.map((r) => (
        <div className="bar-row" key={r.label}>
          <span className="bar-l">{r.label}</span>
          <span className="bar-track">
            <span className={`bar-fill ${r.tone ?? ""}`} style={{ width: `${(r.value / max) * 100}%` }} />
          </span>
          <span className="bar-v">{r.value}</span>
        </div>
      ))}
    </div>
  );
}

export function Json({ value }: { value: unknown }) {
  return <pre className="json">{JSON.stringify(value, null, 2)}</pre>;
}

export function confidenceTone(c: string) {
  return c === "high" ? "ok" : c === "medium" ? "warn" : "dim";
}
