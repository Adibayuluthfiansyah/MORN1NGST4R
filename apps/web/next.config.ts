import type { NextConfig } from "next";
import { PAGE_HEADERS_SOURCE, resolveApiOrigin, securityHeaders } from "./lib/server-config";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  // The browser talks only to this origin. Requests to /api/v1/* are
  // forwarded to the Go API on loopback (D-79). The request proxy checks the
  // browser Host before this rewrite. Go checks the upstream Host and Origin.
  async rewrites() {
    const apiOrigin = resolveApiOrigin(process.env);
    return [{ source: "/api/v1/:path*", destination: `${apiOrigin}/api/v1/:path*` }];
  },
  async headers() {
    return [{ source: PAGE_HEADERS_SOURCE, headers: securityHeaders() }];
  },
};

export default nextConfig;
