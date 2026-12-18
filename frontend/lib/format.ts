export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const STATUSES: { id: string; label: string }[] = [
  { id: "open", label: "Open" },
  { id: "acknowledged", label: "Acknowledged" },
  { id: "in_progress", label: "In Progress" },
  { id: "fixed", label: "Fixed" },
  { id: "retest_required", label: "Retest Required" },
  { id: "reopened", label: "Reopened" },
  { id: "accepted_risk", label: "Accepted Risk" },
  { id: "false_positive", label: "False Positive" },
];

export function statusLabel(id: string): string {
  return STATUSES.find((s) => s.id === id)?.label ?? id;
}

export function when(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function day(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function title(s: string): string {
  return s.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export const PROVIDER_PAGES: Record<string, string[]> = {
  aws: ["aws"],
  azure: ["azure"],
  gcp: ["gcp"],
  oracle: ["oci"],
};

// Builds the scope target list for an account the platform has verified.
export function accountTarget(provider: string, accountRef: string) {
  return { type: "cloud_account", provider, value: accountRef };
}

export function isoInDays(days: number, now: Date = new Date()): string {
  return new Date(now.getTime() + days * 86_400_000).toISOString();
}
