import type { NextConfig } from "next";

// Security headers for every page. The CSP itself is per request, in src/proxy.ts.
const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
];

// Locally, /api goes to the Go service. On Vercel the project's
// rewrites send /api to the `api` service before Next.js sees it, so this is unset there.
// `next dev` defaults to 127.0.0.1:8080; set LOCAL_API_ORIGIN for `next build` +
// `next start` against the local stack. Only loopback addresses are accepted.
const localApi =
  process.env.LOCAL_API_ORIGIN ?? (process.env.NODE_ENV === "development" ? "http://127.0.0.1:8080" : undefined);
if (localApi && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(localApi)) {
  throw new Error(`LOCAL_API_ORIGIN must be a loopback http origin, got ${localApi}`);
}

const nextConfig: NextConfig = {
  poweredByHeader: false,
  async headers() {
    // Not on /api: the Go service sets its own (duplicates would be invalid).
    return [{ source: "/:path((?!api/).*)", headers: securityHeaders }];
  },
  async rewrites() {
    return localApi ? [{ source: "/api/:path*", destination: `${localApi}/api/:path*` }] : [];
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
