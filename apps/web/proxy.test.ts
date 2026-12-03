import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { unstable_doesMiddlewareMatch } from "next/experimental/testing/server";
import { buildCSP, config, generateNonce, isAllowedHost, proxy } from "./proxy";

describe("proxy CSP and Host enforcement", () => {
  it.each(["/api/v1/session", "/login"])("runs the guard for prefetched %s", (url) => {
    expect(unstable_doesMiddlewareMatch({
      config,
      nextConfig: {},
      url,
      headers: { "next-router-prefetch": "1", purpose: "prefetch" },
    })).toBe(true);
  });

  it("generates unique 128-bit base64 nonces per call", () => {
    const a = generateNonce();
    const b = generateNonce();
    expect(a).not.toBe(b);
    expect(Buffer.from(a, "base64")).toHaveLength(16);
  });

  it("builds a strict production CSP without unsafe-inline or unsafe-eval", () => {
    const csp = buildCSP("testnonce==", false);
    expect(csp).toContain("script-src 'self' 'nonce-testnonce=='");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
  });

  it("accepts only loopback Host headers and refuses rebound hostnames", () => {
    expect(isAllowedHost("127.0.0.1:3000")).toBe(true);
    expect(isAllowedHost("localhost:3000")).toBe(true);
    expect(isAllowedHost("[::1]:3000")).toBe(true);
    expect(isAllowedHost("evil.example:3000")).toBe(false);
    expect(isAllowedHost("localhost.evil.example:3000")).toBe(false);
    expect(isAllowedHost("127.0.0.1:3000/extra")).toBe(false);
    expect(isAllowedHost(null)).toBe(false);
  });

  it("rejects rebound Host headers with 403 host_denied on both pages and /api/*", async () => {
    const pageRes = proxy(
      new NextRequest("http://evil.example:3000/login", {
        headers: { host: "evil.example:3000" },
      }),
    );
    expect(pageRes.status).toBe(403);
    expect(await pageRes.json()).toEqual({
      error: { code: "host_denied", message: "Host is not allowed." },
    });

    const apiRes = proxy(
      new NextRequest("http://evil.example:3000/api/v1/session", {
        headers: { host: "evil.example:3000" },
      }),
    );
    expect(apiRes.status).toBe(403);
    expect(await apiRes.json()).toEqual({
      error: { code: "host_denied", message: "Host is not allowed." },
    });
  });

  it("passes allowed /api/* requests through without attaching Next.js CSP headers", () => {
    const res = proxy(
      new NextRequest("http://127.0.0.1:3000/api/v1/session", {
        headers: { host: "127.0.0.1:3000" },
      }),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-security-policy")).toBeNull();
  });

  it("attaches fresh per-request CSP nonces and framing denial headers to HTML pages", () => {
    const req1 = new NextRequest("http://127.0.0.1:3000/login", {
      headers: { host: "127.0.0.1:3000" },
    });
    const req2 = new NextRequest("http://127.0.0.1:3000/login", {
      headers: { host: "127.0.0.1:3000" },
    });
    const res1 = proxy(req1);
    const res2 = proxy(req2);

    const csp1 = res1.headers.get("content-security-policy") ?? "";
    const csp2 = res2.headers.get("content-security-policy") ?? "";
    expect(csp1).toContain("script-src 'self' 'nonce-");
    expect(csp1).toContain("frame-ancestors 'none'");
    expect(csp1).not.toBe(csp2);
    expect(res1.headers.get("x-frame-options")).toBe("DENY");
    expect(res1.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res1.headers.get("referrer-policy")).toBe("no-referrer");
  });
});
