import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";

export const metadata: Metadata = {
  title: "CloudSec — Multi-Cloud Security Assessment",
  description: "Authorised, read-only cloud security assessment and external attack surface review.",
  robots: { index: false, follow: false },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading the request headers makes every page render per request, which is
  // what lets Next.js attach the CSP nonce set in proxy.ts to its scripts.
  await headers();
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
