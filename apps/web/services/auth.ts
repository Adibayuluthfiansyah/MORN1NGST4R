import type { components, paths } from "./generated/openapi";
import { createApiClient } from "./api-client";

export type SessionState = components["schemas"]["SessionState"];
export type ErrorResponse = components["schemas"]["ErrorResponse"];
export type ReauthPurpose = components["schemas"]["ReauthRequest"]["purpose"];
export type SetupResponse = paths["/setup/account"]["post"]["responses"]["201"]["content"]["application/json"];
export type RecoveryResetResponse = paths["/recovery/reset"]["post"]["responses"]["200"]["content"]["application/json"];
export type ReauthGrantResponse =
  paths["/session/reauthenticate"]["post"]["responses"]["200"]["content"]["application/json"];

export interface ApiFailure {
  status: number;
  code: string;
  message: string;
  fields: Array<{ field: string; code: string; message: string }>;
}

const ERROR_MESSAGES: Record<string, string> = {
  invalid_credentials: "Username or password was not accepted.",
  bootstrap_secret_invalid: "Bootstrap secret was not accepted.",
  recovery_invalid: "Recovery code was not accepted.",
  reauth_required: "Fresh password confirmation is required for this action.",
  reauth_invalid: "Password confirmation expired or did not match. Try again.",
  csrf_invalid: "Security token expired. Reloading session state—please submit again.",
  origin_denied: "Request origin was refused by the local API.",
  host_denied: "Host header was refused by the local API.",
  rate_limited: "Too many attempts. Wait before trying again.",
  validation_failed: "Check the highlighted fields and try again.",
  account_exists: "An account is already initialized on this installation.",
  setup_unavailable: "Account setup is currently unavailable.",
  recovery_required: "Database restore detected. Complete reconciliation before continuing.",
  recovery_not_required: "This installation does not require recovery reconciliation.",
  session_expired: "Your session expired. Sign in again.",
  unauthenticated: "Sign in to continue.",
  database_unavailable: "The local database is currently unavailable.",
};

export function parseApiFailure(status: number, error: unknown): ApiFailure {
  const errObj =
    typeof error === "object" && error !== null && "error" in error
      ? (error as ErrorResponse).error
      : undefined;
  const code = typeof errObj?.code === "string" ? errObj.code : "request_failed";
  const fields = Array.isArray(errObj?.fieldErrors) ? errObj.fieldErrors : [];
  const message = ERROR_MESSAGES[code] ?? errObj?.message ?? "Request failed. Try again.";
  return { status, code, message, fields };
}

export async function getSessionState(fetchImpl: typeof fetch = fetch): Promise<SessionState> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.GET("/session", {
    credentials: "same-origin",
    cache: "no-store",
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data;
}

export async function setupAccount(
  csrfToken: string,
  body: components["schemas"]["SetupAccountRequest"],
  fetchImpl: typeof fetch = fetch,
): Promise<SetupResponse> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.POST("/setup/account", {
    headers: { "X-CSRF-Token": csrfToken },
    body,
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data;
}

export async function loginSession(
  csrfToken: string,
  body: components["schemas"]["LoginRequest"],
  fetchImpl: typeof fetch = fetch,
): Promise<SessionState> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.POST("/session/login", {
    headers: { "X-CSRF-Token": csrfToken },
    body,
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data;
}

export async function logoutSession(
  csrfToken: string,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  const client = createApiClient(fetchImpl);
  const { error, response } = await client.POST("/session/logout", {
    headers: { "X-CSRF-Token": csrfToken },
  });
  if (!response.ok) {
    throw parseApiFailure(response.status, error);
  }
}

export async function resetPasswordWithRecoveryCode(
  csrfToken: string,
  body: components["schemas"]["RecoveryResetRequest"],
  fetchImpl: typeof fetch = fetch,
): Promise<RecoveryResetResponse> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.POST("/recovery/reset", {
    headers: { "X-CSRF-Token": csrfToken },
    body,
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data;
}

export async function reconcileRecovery(
  csrfToken: string,
  body: { password: string; newPassword: string; confirmRevocation: boolean },
  fetchImpl: typeof fetch = fetch,
): Promise<{ generation: number; recoveryCode: string; revokedSessions: number; cancelledJobs: number }> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.POST("/system/recovery/reconcile", {
    headers: { "X-CSRF-Token": csrfToken },
    // M4 owner-approved reconcile contract also carries newPassword and returns recoveryCode.
    body: body as components["schemas"]["RecoveryReconcileRequest"],
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data as unknown as {
    generation: number;
    recoveryCode: string;
    revokedSessions: number;
    cancelledJobs: number;
  };
}

export async function reauthenticate(
  csrfToken: string,
  body: components["schemas"]["ReauthRequest"],
  fetchImpl: typeof fetch = fetch,
): Promise<ReauthGrantResponse> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.POST("/session/reauthenticate", {
    headers: { "X-CSRF-Token": csrfToken },
    body,
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data;
}

export async function rotateRecoveryCode(
  csrfToken: string,
  reauthGrantId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<components["schemas"]["RotateRecoveryCodeResponse"]> {
  const client = createApiClient(fetchImpl);
  const { data, error, response } = await client.POST("/account/recovery-code", {
    headers: { "X-CSRF-Token": csrfToken },
    body: { reauthGrantId },
  });
  if (!response.ok || !data) {
    throw parseApiFailure(response.status, error);
  }
  return data;
}
