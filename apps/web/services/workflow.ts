/**
 * Typed M24 workflow API client built over the P-43 generated OpenAPI client.
 * Connects the assessment review, evidence integrity check, and Markdown report
 * export workflow to the same-origin Go API routes without bypassing server-side
 * authorization, CSRF, or verification boundaries.
 */

import { createApiClient } from "./api-client";
import { parseApiFailure } from "./auth";

export interface EvidenceSummary {
  id: string;
  kind: string;
  integrityState: string;
  sha256: string;
  sizeBytes: number;
  capturedAt: string;
}

export interface ReportMemberSummary {
  findingId: string;
  section: string;
  findingStatusAtInclusion: string;
}

export interface ReportSummary {
  id: string;
  assessmentId: string;
  title: string;
  state: string;
  format: string;
  sha256: string | null;
  sizeBytes: number;
  createdAt: string;
  finalizedAt: string | null;
  findings: ReportMemberSummary[];
}

export interface WorkflowResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  errorCode?: string;
  errorMessage?: string;
}

export function capDisplay(value: string, maxLen = 160): string {
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, "");
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 3)}...`;
}

function failResult<T>(status: number, err?: unknown): WorkflowResult<T> {
  const parsed = parseApiFailure(status, err);
  return {
    ok: false,
    status,
    errorCode: parsed.code,
    errorMessage: parsed.message,
  };
}

export async function listAssessmentEvidence(assessmentId: string): Promise<WorkflowResult<EvidenceSummary[]>> {
  try {
    const res = await createApiClient().GET("/assessments/{assessmentId}/evidence", {
      params: { path: { assessmentId } },
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    const rawItems = (res.data as { items?: Array<Record<string, unknown>> }).items ?? [];
    const items: EvidenceSummary[] = rawItems.map((it) => ({
      id: String(it.id ?? ""),
      kind: String(it.kind ?? ""),
      integrityState: String(it.integrityState ?? it.integrity_state ?? "unchecked"),
      sha256: String(it.sha256 ?? ""),
      sizeBytes: Number(it.sizeBytes ?? it.size_bytes ?? 0),
      capturedAt: String(it.capturedAt ?? it.captured_at ?? ""),
    }));
    return { ok: true, status: res.response.status, data: items };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function runEvidenceIntegrityCheck(
  evidenceId: string,
  csrfToken: string,
): Promise<WorkflowResult<{ id: string; result: string }>> {
  try {
    const res = await createApiClient().POST("/evidence/{evidenceId}/integrity-checks", {
      params: { path: { evidenceId } },
      headers: { "X-CSRF-Token": csrfToken },
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    const d = res.data as Record<string, unknown>;
    return {
      ok: true,
      status: res.response.status,
      data: { id: String(d.id ?? ""), result: String(d.result ?? "") },
    };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function listAssessmentReports(assessmentId: string): Promise<WorkflowResult<ReportSummary[]>> {
  try {
    const res = await createApiClient().GET("/assessments/{assessmentId}/reports", {
      params: { path: { assessmentId } },
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    const rawItems = (res.data as { items?: ReportSummary[] }).items ?? [];
    return { ok: true, status: res.response.status, data: rawItems };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function createDraftReport(
  assessmentId: string,
  title: string,
  idempotencyKey: string,
  csrfToken: string,
): Promise<WorkflowResult<ReportSummary>> {
  try {
    const res = await createApiClient().POST("/assessments/{assessmentId}/reports", {
      params: { path: { assessmentId }, header: { "Idempotency-Key": idempotencyKey } },
      headers: { "X-CSRF-Token": csrfToken },
      body: { title } as never,
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    return { ok: true, status: res.response.status, data: res.data as unknown as ReportSummary };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function generateReport(
  reportId: string,
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<ReportSummary>> {
  try {
    const res = await createApiClient().POST("/reports/{reportId}/generate", {
      params: { path: { reportId } },
      headers: { "X-CSRF-Token": csrfToken },
      body: { reason } as never,
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    return { ok: true, status: res.response.status, data: res.data as unknown as ReportSummary };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function finalizeReport(
  reportId: string,
  reason: string,
  csrfToken: string,
): Promise<WorkflowResult<ReportSummary>> {
  try {
    const res = await createApiClient().POST("/reports/{reportId}/finalize", {
      params: { path: { reportId } },
      headers: { "X-CSRF-Token": csrfToken },
      body: { reason } as never,
    });
    if (res.error || !res.data) {
      return failResult(res.response.status, res.error);
    }
    return { ok: true, status: res.response.status, data: res.data as unknown as ReportSummary };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}

export async function exportReportMarkdown(reportId: string): Promise<WorkflowResult<string>> {
  try {
    const response = await fetch(`/api/v1/reports/${encodeURIComponent(reportId)}/content`, {
      method: "GET",
      credentials: "same-origin",
    });
    if (!response.ok) {
      return { ok: false, status: response.status, errorCode: "export_failed", errorMessage: "Report export failed." };
    }
    const text = await response.text();
    return { ok: true, status: response.status, data: text };
  } catch {
    return { ok: false, status: 0, errorCode: "network_error", errorMessage: "Backend is unreachable." };
  }
}
