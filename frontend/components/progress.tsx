"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Assessment } from "@/lib/types";
import { Pill } from "@/components/ui";
import { title, when } from "@/lib/format";

type Event = { id: number; ts: string; level: string; message: string };
const DONE = ["completed", "completed_with_errors", "failed", "cancelled"];

// Live view of one assessment: status, progress and the event log, polled
// until the run reaches a final state.
export function RunProgress({ id, compact = false }: { id: string; compact?: boolean }) {
  const [a, setA] = useState<Assessment | null>(null);
  const [events, setEvents] = useState<Event[]>([]);
  const [err, setErr] = useState("");

  useEffect(() => {
    let stop = false;
    let after = 0;
    async function tick() {
      try {
        const cur = await api<Assessment>(`/api/assessments/${id}`);
        const ev = await api<Event[]>(`/api/assessments/${id}/events?after=${after}`);
        if (stop) return;
        if (ev.length) {
          after = ev[ev.length - 1].id;
          setEvents((old) => [...old, ...ev].slice(-300));
        }
        setA(cur);
        if (DONE.includes(cur.status)) return;
      } catch (e) {
        if (!stop) setErr((e as Error).message);
      }
      if (!stop) setTimeout(tick, 2000);
    }
    tick();
    return () => {
      stop = true;
    };
  }, [id]);

  async function cancel() {
    try {
      await api(`/api/assessments/${id}/cancel`, "POST");
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  if (!a) return <p className="muted">{err || "Loading run…"}</p>;
  const pr = a.progress || { done: 0, total: 0, module: "" };
  const pct = DONE.includes(a.status) ? 100 : pr.total ? Math.round((pr.done / pr.total) * 100) : 0;
  return (
    <div className="stack">
      <div className="row between">
        <span>
          <strong>{a.provider}</strong> <Pill tone={`st-${a.status}`}>{title(a.status)}</Pill>{" "}
          <span className="small muted">
            started {when(a.started_at || a.created_at)}
            {pr.module ? ` · running ${pr.module}` : ""}
          </span>
        </span>
        <span className="row">
          {!DONE.includes(a.status) && (
            <button className="btn ghost" onClick={cancel}>
              Cancel run
            </button>
          )}
          <Link className="btn" href={`/history/${a.id}`}>
            Open run
          </Link>
        </span>
      </div>
      <div className="meter" aria-label="progress">
        <span style={{ width: `${Math.min(100, pct)}%` }} />
      </div>
      {a.error && <div className="alert err">{a.error}</div>}
      {Object.keys(a.stats || {}).length > 0 && (
        <p className="small muted">
          {Object.entries(a.stats)
            .map(([k, v]) => `${title(k)}: ${v}`)
            .join(" · ")}
        </p>
      )}
      {!compact && (
        <div className="log" role="log">
          {events.map((e) => (
            <div key={e.id} className={`log-${e.level}`}>
              <span className="muted">{new Date(e.ts).toLocaleTimeString()}</span> {e.message}
            </div>
          ))}
        </div>
      )}
      {err && <div className="alert err">{err}</div>}
    </div>
  );
}
