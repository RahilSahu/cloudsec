"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "@/lib/api";

export type Me = {
  user: { id: string; email: string; full_name: string; role: string; mfa_enabled: boolean; tenant_id: string };
  mfa_pending: boolean;
  mfa_setup_required: boolean;
};

const MeCtx = createContext<Me | null>(null);
export const useMe = () => useContext(MeCtx);
export const canWrite = (me: Me | null) => me?.user.role === "admin" || me?.user.role === "assessor";

export const NAV: { href: string; label: string; icon: string }[] = [
  { href: "/", label: "Overview", icon: "◎" },
  { href: "/discovery", label: "Asset Discovery", icon: "⌕" },
  { href: "/accounts", label: "Cloud Accounts", icon: "☁" },
  { href: "/providers/aws", label: "AWS Security", icon: "A" },
  { href: "/providers/azure", label: "Azure Security", icon: "Z" },
  { href: "/providers/gcp", label: "GCP Security", icon: "G" },
  { href: "/providers/oci", label: "Oracle Cloud Security", icon: "O" },
  { href: "/assess", label: "Multi-Cloud Assessment", icon: "▶" },
  { href: "/external", label: "External Attack Surface", icon: "⊕" },
  { href: "/findings", label: "Findings", icon: "!" },
  { href: "/vulnerabilities", label: "Vulnerability Management", icon: "≡" },
  { href: "/remediation", label: "Remediation Tracking", icon: "✓" },
  { href: "/reports", label: "Reports", icon: "▤" },
  { href: "/history", label: "Scan History", icon: "↺" },
  { href: "/integrations", label: "Integrations", icon: "⇄" },
  { href: "/settings", label: "Settings", icon: "⚙" },
];

function active(path: string, href: string) {
  return href === "/" ? path === "/" : path === href || path.startsWith(href + "/");
}

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname() || "/";
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    api<Me>("/api/auth/me")
      .then((m) => {
        if (m.mfa_pending) router.replace("/login?step=mfa");
        else if (m.mfa_setup_required) router.replace("/login?step=enrol");
        else setMe(m);
      })
      .catch(() => router.replace("/login"))
      .finally(() => setChecked(true));
  }, [router]);

  async function signOut() {
    try {
      await api("/api/auth/logout", "POST");
    } finally {
      router.replace("/login");
    }
  }

  if (!checked || !me) return <div className="boot muted">Checking your session…</div>;

  return (
    <MeCtx.Provider value={me}>
      <div className="app">
        <aside className="side">
          <div className="brand">
            <span className="logo" aria-hidden>
              ◈
            </span>
            <span>
              CloudSec
              <small>Security Assessment</small>
            </span>
          </div>
          <nav aria-label="Main">
            {NAV.map((n) => (
              <Link key={n.href} href={n.href} className={active(path, n.href) ? "nav on" : "nav"}>
                <span className="ico" aria-hidden>
                  {n.icon}
                </span>
                {n.label}
              </Link>
            ))}
          </nav>
        </aside>
        <div className="main">
          <header className="top">
            <span className="muted small">Read-only by default · every scan needs a recorded authorisation</span>
            <div className="row">
              <span className="who">
                {me.user.full_name || me.user.email}
                <small>{me.user.role}</small>
              </span>
              <button className="btn ghost" onClick={signOut}>
                Sign out
              </button>
            </div>
          </header>
          <main className="content">{children}</main>
        </div>
      </div>
    </MeCtx.Provider>
  );
}
