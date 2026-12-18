"use client";

import type { AuthMethod } from "@/lib/types";

// Credential fields. Secret fields are password inputs, never echoed back by
// the API, and cleared from memory by the caller after submission.
export function CredentialFields({
  method,
  values,
  onChange,
}: {
  method: AuthMethod;
  values: Record<string, string>;
  onChange: (v: Record<string, string>) => void;
}) {
  return (
    <div className="stack">
      {method.notes && <p className="small notice">{method.notes}</p>}
      {method.fields.map((f) => (
        <label key={f.name}>
          {f.label}
          {f.required ? "" : " (optional)"}
          {f.multiline ? (
            <textarea
              rows={6}
              spellCheck={false}
              autoComplete="off"
              className={f.secret ? "secret-in" : ""}
              placeholder={f.placeholder}
              value={values[f.name] ?? ""}
              onChange={(e) => onChange({ ...values, [f.name]: e.target.value })}
            />
          ) : (
            <input
              type={f.secret ? "password" : "text"}
              autoComplete={f.secret ? "new-password" : "off"}
              spellCheck={false}
              placeholder={f.placeholder}
              value={values[f.name] ?? ""}
              onChange={(e) => onChange({ ...values, [f.name]: e.target.value })}
            />
          )}
          {f.help && <span className="small muted">{f.help}</span>}
        </label>
      ))}
    </div>
  );
}
