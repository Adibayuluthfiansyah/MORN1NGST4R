import { NextRequest, NextResponse } from "next/server";

const ALLOWED_LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/**
 * Validates that the incoming HTTP Host header targets loopback only (T-55,
 * TD-M4-04). Next.js rewrites replace Host with the upstream loopback origin,
 * so the edge proxy must reject rebound hostnames before any rewrite runs.
 */
export function isAllowedHost(hostHeader: string | null): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim();
  if (trimmed === "" || trimmed !== hostHeader || /\s/.test(trimmed)) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(`http://${trimmed}`);
  } catch {
    return false;
  }
  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    return false;
  }
  if (parsed.host.toLowerCase() !== trimmed.toLowerCase()) {
    return false;
  }
  return ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
}

/**
 * Generates a 128-bit cryptographic base64 nonce for per-request CSP (M13).
 * Uses Web Crypto so it runs identically in Node.js and Edge runtimes.
 */
export function generateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/**
 * Builds the strict nonce-based Content-Security-Policy for HTML pages.
 * Production never permits 'unsafe-inline' or 'unsafe-eval'.
 */
export function buildCSP(nonce: string, isDev = false): string {
  const scriptSrc = isDev
    ? `script-src 'self' 'nonce-${nonce}' 'unsafe-eval'`
    : `script-src 'self' 'nonce-${nonce}'`;
  return [
    "default-src 'self'",
    scriptSrc,
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/**
 * Next.js 16 request proxy (replaces middleware.ts). Enforces the loopback
 * Host allow-list on all routes (including /api/* before rewrites overwrite
 * Host, closing TD-M4-04 / T-55), leaves /api/* response security headers to
 * Go (D-79, API-19), and attaches a per-request CSP nonce and framing denial
 * headers to every HTML page response.
 */
export function proxy(request: NextRequest): NextResponse {
  if (!isAllowedHost(request.headers.get("host"))) {
    return NextResponse.json(
      { error: { code: "host_denied", message: "Host is not allowed." } },
      {
        status: 403,
        headers: {
          "Content-Security-Policy": "frame-ancestors 'none'",
          "X-Frame-Options": "DENY",
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        },
      },
    );
  }

  if (request.nextUrl.pathname.startsWith("/api/v1/")) {
    return NextResponse.next();
  }

  const nonce = generateNonce();
  const isDev = process.env.NODE_ENV === "development";
  const csp = buildCSP(nonce, isDev);

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("content-security-policy", csp);

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });
  response.headers.set("Content-Security-Policy", csp);
  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("Referrer-Policy", "no-referrer");
  return response;
}

export const config = {
  // Prefetch headers are client-controlled. They never skip the Host guard.
  matcher: ["/((?!_next/static|_next/image|favicon\\.ico).*)"],
};
