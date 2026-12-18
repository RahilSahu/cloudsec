import type { NextConfig } from "next";

// In development the console proxies /api to the FastAPI backend so that the
// session and CSRF cookies stay same-origin. In Docker the reverse proxy does
// this instead and API_ORIGIN is left unset.
const apiOrigin = process.env.API_ORIGIN;

const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
  async rewrites() {
    return apiOrigin ? [{ source: "/api/:path*", destination: `${apiOrigin}/api/:path*` }] : [];
  },
};

export default config;
