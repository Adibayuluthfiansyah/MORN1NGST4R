/**
 * Typed client for the public health readiness probe of the Go API,
 * backed by the P-43 OpenAPI-generated client (openapi-fetch + openapi-typescript).
 */
import { createApiClient } from "./api-client";

export type ApiState = "ready" | "not_ready" | "unreachable";

export const READINESS_PATH = "/api/v1/health/ready";

/** Upper bound for one probe, request and body together. */
export const READINESS_TIMEOUT_MS = 5000;

export interface ReadinessOptions {
  /** Overrides READINESS_TIMEOUT_MS. */
  timeoutMs?: number;
}

/**
 * Asks the API whether it is ready via the generated client. Only two answers
 * count: 200 with `{ status: "ready" }` and 503 with `{ status: "not_ready" }`.
 * Any other status, body, redirect, timeout, or network error is "unreachable".
 */
export async function fetchReadiness(
  fetchImpl: typeof fetch = fetch,
  { timeoutMs = READINESS_TIMEOUT_MS }: ReadinessOptions = {},
): Promise<ApiState> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const client = createApiClient(fetchImpl);
    const { data, error, response } = await client.GET("/health/ready", {
      credentials: "omit", // Public probe: send no cookie.
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
    if (response.status === 200 && data?.status === "ready") return "ready";
    if (response.status === 503 && (error as { status?: unknown } | undefined)?.status === "not_ready") {
      return "not_ready";
    }
    return "unreachable";
  } catch {
    return "unreachable";
  } finally {
    clearTimeout(timer);
  }
}
