"use client";

type Doc = { name: string; format?: string; content: string };

export function PermissionTemplate({ t }: { t: Record<string, unknown> }) {
  const docs = (t.documents as Doc[] | undefined) ?? [];
  const notes = (t.notes as string[] | undefined) ?? [];
  const cli = t.cli as string | string[] | undefined;
  const rest = Object.fromEntries(Object.entries(t).filter(([k]) => !["documents", "notes", "cli", "provider"].includes(k)));
  return (
    <div className="stack">
      {notes.length > 0 && (
        <ul className="small">
          {notes.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      )}
      {docs.map((d) => (
        <div key={d.name}>
          <h4>{d.name}</h4>
          <pre className="json">{d.content}</pre>
        </div>
      ))}
      {Object.entries(rest).map(([k, v]) => (
        <div key={k}>
          <h4>{k.replace(/_/g, " ")}</h4>
          <pre className="json">{typeof v === "string" ? v : JSON.stringify(v, null, 2)}</pre>
        </div>
      ))}
      {cli && (
        <div>
          <h4>Command line</h4>
          <pre className="json">{Array.isArray(cli) ? cli.join("\n") : cli}</pre>
        </div>
      )}
    </div>
  );
}
