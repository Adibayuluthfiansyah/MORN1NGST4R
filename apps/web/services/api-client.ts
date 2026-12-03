import createClient from "openapi-fetch";
import type { paths } from "./generated/openapi";

export const API_BASE_URL = "/api/v1";
const INTERNAL_BASE_ORIGIN = "http://localhost";

/**
 * Creates a typed OpenAPI 3.1 client (P-43, D-80) targeting the same-origin
 * Next.js rewrite to the local Go API (D-79).
 *
 * openapi-fetch builds a standard Request object internally; using a synthetic
 * base origin and unwrapping it to the relative `/api/v1/...` path + RequestInit
 * guarantees identical same-origin behavior in browsers and Node/jsdom tests.
 */
export function createApiClient(fetchImpl: typeof fetch = fetch) {
  const sameOriginFetch: typeof fetch = async (input, init) => {
    if (input instanceof Request) {
      const parsed = new URL(input.url);
      const relativePath = `${parsed.pathname}${parsed.search}`;
      const body =
        input.method === "GET" || input.method === "HEAD" ? undefined : await input.clone().text();
      return fetchImpl(relativePath, {
        method: input.method,
        headers: input.headers,
        body: body && body.length > 0 ? body : undefined,
        credentials: input.credentials,
        cache: input.cache,
        redirect: input.redirect,
        signal: input.signal,
        ...init,
      });
    }
    return fetchImpl(input, init);
  };

  return createClient<paths>({
    baseUrl: `${INTERNAL_BASE_ORIGIN}${API_BASE_URL}`,
    fetch: sameOriginFetch,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
}
